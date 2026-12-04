/* Ingreso seguro de SC-CAD para el sitio web.
   El aplicativo viaja cifrado (AES-256-GCM) en app.cifrado.js. Cada usuario tiene la llave maestra envuelta con una
   llave derivada de su contraseña (PBKDF2-SHA-256, 600.000 iteraciones) en acceso.js. Sin una contraseña válida no
   hay forma de leer el código ni los datos. La contraseña nunca sale del equipo. */
(() => {
  const TIEMPO = (window.SCCAD_INACTIVIDAD_MIN || 15) * 60000, MAX_INTENTOS = 5, BLOQUEO = 5 * 60000;
  const te = new TextEncoder(), td = new TextDecoder(), S = crypto.subtle;
  const b64 = u => { let s = ""; const a = new Uint8Array(u); for (let i = 0; i < a.length; i += 32768) s += String.fromCharCode.apply(null, a.subarray(i, i + 32768)); return btoa(s); };
  const ub64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
  const normU = u => String(u || "").trim().toLowerCase();
  const huella = async u => hex(await S.digest("SHA-256", te.encode("sccad:" + normU(u))));
  const derivar = async (pw, salt, iter) => S.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: iter }, await S.importKey("raw", te.encode(pw), "PBKDF2", false, ["deriveKey"]), { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const llave = raw => S.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  const des = async (k, o) => new Uint8Array(await S.decrypt({ name: "AES-GCM", iv: ub64(o.iv) }, k, ub64(o.ct)));
  const cif = async (k, bytes) => { const iv = crypto.getRandomValues(new Uint8Array(12)); return { iv: b64(iv), ct: b64(await S.encrypt({ name: "AES-GCM", iv }, k, bytes)) }; };
  const ls = { get: (k, d) => { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch (e) { return d; } }, set: (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { } } };
  const ss = { get: k => { try { return JSON.parse(sessionStorage.getItem(k)); } catch (e) { return null; } }, set: (k, v) => { try { sessionStorage.setItem(k, JSON.stringify(v)); } catch (e) { } }, del: k => { try { sessionStorage.removeItem(k); } catch (e) { } } };
  const $ = s => document.querySelector(s), A = window.SCCAD_ACCESO, APP = window.SCCAD_APP;
  const fFH = t => new Date(t).toLocaleString("es-CO", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
  const registrar = (u, ok) => { const L = ls.get("sccad-ingresos", []); L.unshift({ u: normU(u), ok, t: Date.now() }); ls.set("sccad-ingresos", L.slice(0, 30)); };

  function pintarEstado() {
    const L = ls.get("sccad-ingresos", []), ult = L.find(x => x.ok), fall = ult ? L.slice(0, L.indexOf(ult)).length : L.length;
    $("#gUlt").textContent = ult ? `Último ingreso en este equipo: ${fFH(ult.t)} (${ult.u}).${fall ? ` Intentos fallidos desde entonces: ${fall}.` : ""}` : "";
    const msg = ss.get("sccad-msg"); if (msg) { aviso(msg, false); ss.del("sccad-msg"); }
  }
  function aviso(t, malo = true) { const m = $("#gMsg"); m.textContent = t; m.className = "gate-msg" + (malo ? " malo" : ""); }

  async function ingresar(usuario, clave) {
    const bq = ls.get("sccad-bloqueo", { n: 0, hasta: 0 });
    if (bq.hasta > Date.now()) { aviso(`Acceso bloqueado por intentos fallidos. Intente de nuevo a partir de las ${new Date(bq.hasta).toLocaleTimeString("es-CO", { hour: "2-digit", minute: "2-digit" })}`); return; }
    const h = await huella(usuario), c = A.cuentas.find(x => x.h === h);
    try {
      const dk = await derivar(clave, ub64(c ? c.salt : A.senuelo), A.iter);
      if (!c) throw 0;
      const datos = JSON.parse(td.decode(await des(dk, c)));
      ls.set("sccad-bloqueo", { n: 0, hasta: 0 }); registrar(usuario, true);
      const ses = { usuario: datos.usuario, nombre: datos.nombre, rol: datos.rol, k: datos.k, t: Date.now(), ini: Date.now() };
      ss.set("sccad-ses", ses); await abrir(ses);
    } catch (e) {
      registrar(usuario, false); const n = bq.n + 1;
      if (n >= MAX_INTENTOS) { ls.set("sccad-bloqueo", { n: 0, hasta: Date.now() + BLOQUEO }); aviso("Demasiados intentos fallidos: el acceso queda bloqueado 5 minutos en este equipo."); }
      else { ls.set("sccad-bloqueo", { n, hasta: 0 }); aviso(`Usuario o contraseña incorrectos. Le quedan ${MAX_INTENTOS - n} intentos antes del bloqueo.`); }
    }
  }

  async function abrir(ses) {
    let K, src;
    try { K = await llave(ub64(ses.k)); src = td.decode(await des(K, APP)); }
    catch (e) { ss.del("sccad-ses"); aviso("La versión publicada cambió: ingrese de nuevo."); return; }
    window.SCCAD_SESION = Object.freeze({ usuario: ses.usuario, nombre: ses.nombre, rol: ses.rol, desde: ses.ini });
    window.SCCAD_CIFRA = Object.freeze({ enc: b => cif(K, b), dec: o => des(K, o) });
    window.SCCAD_SALIR = motivo => { ss.del("sccad-ses"); if (motivo) ss.set("sccad-msg", motivo); location.replace(location.pathname); };
    window.SCCAD_ACCESO_ADMIN = ses.rol === "Administrador" ? Object.freeze({
      async listar() { return JSON.parse(td.decode(await des(K, A.lista))); },
      async generar(usuarios, nuevas) {
        const cuentas = [];
        for (const u of usuarios) {
          const h = await huella(u.usuario), p = nuevas[normU(u.usuario)];
          if (p) { const salt = crypto.getRandomValues(new Uint8Array(16)), dk = await derivar(p, salt, A.iter); cuentas.push({ h, salt: b64(salt), ...(await cif(dk, te.encode(JSON.stringify({ k: ses.k, usuario: normU(u.usuario), nombre: u.nombre, rol: u.rol })))) }); }
          else { const c = A.cuentas.find(x => x.h === h); if (!c) throw new Error("Falta la contraseña de " + u.usuario); cuentas.push(c); }
        }
        const lista = await cif(K, te.encode(JSON.stringify(usuarios.map(u => ({ usuario: normU(u.usuario), nombre: u.nombre, rol: u.rol })))));
        A.cuentas = cuentas; A.lista = lista;
        return "/* SC-CAD · cuentas de acceso cifradas (" + new Date().toISOString() + "). No contiene contraseñas. */\nwindow.SCCAD_ACCESO = " + JSON.stringify({ v: 1, iter: A.iter, senuelo: A.senuelo, lista, cuentas }) + ";\n";
      }
    }) : null;
    let ultimo = Date.now();
    const toque = () => { const now = Date.now(); if (now - ultimo > 20000) { ultimo = now; const s = ss.get("sccad-ses"); if (s) { s.t = now; ss.set("sccad-ses", s); } } };
    ["pointerdown", "keydown", "wheel", "touchstart"].forEach(e => addEventListener(e, toque, { passive: true }));
    setInterval(() => { const s = ss.get("sccad-ses"); if (!s || Date.now() - Math.max(s.t, ultimo) > TIEMPO) window.SCCAD_SALIR("Sesión cerrada por inactividad. Ingrese de nuevo."); }, 15000);
    $("#gate").remove(); document.body.classList.remove("bloqueado");
    const sc = document.createElement("script"); sc.textContent = src + "\n//# sourceURL=sccad-app.js"; document.body.appendChild(sc);
  }

  const ses = ss.get("sccad-ses");
  if (ses && Date.now() - ses.t < TIEMPO) { abrir(ses); return; }
  if (ses) { ss.del("sccad-ses"); ss.set("sccad-msg", "Sesión cerrada por inactividad. Ingrese de nuevo."); }
  pintarEstado();
  $("#gVer").onclick = () => { const i = $("#gClave"), v = i.type === "password"; i.type = v ? "text" : "password"; $("#gVer").textContent = v ? "Ocultar" : "Mostrar"; $("#gVer").setAttribute("aria-pressed", v); };
  $("#gForm").onsubmit = async e => {
    e.preventDefault(); const u = $("#gUsuario").value, c = $("#gClave").value, b = $("#gBtn");
    if (!u.trim() || !c) { aviso("Escriba su usuario y su contraseña."); return; }
    b.disabled = true; b.textContent = "Verificando…"; aviso("", false);
    try { await ingresar(u, c); } finally { if ($("#gBtn")) { b.disabled = false; b.textContent = "Ingresar"; $("#gClave").value = ""; $("#gClave").focus(); } }
  };
  $("#gUsuario").focus();
})();
