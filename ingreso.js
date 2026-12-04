/* Ingreso seguro de SC-CAD para el sitio web.
   El aplicativo viaja cifrado (AES-256-GCM) en app.cifrado.js. Cada usuario tiene la llave maestra envuelta con una
   llave derivada de su contraseña (PBKDF2-SHA-256, 600.000 iteraciones) en acceso.js. Sin una contraseña válida no
   hay forma de leer el código ni los datos. La contraseña nunca sale del equipo. */
(() => {
  /* Inactividad: 15 minutos. Tiempo máximo de conexión: 8 horas (una jornada). Al actualizar o reabrir la página la sesión se cierra. */
  const TIEMPO = (window.SCCAD_INACTIVIDAD_MIN || 15) * 60000, MAX_CONEXION = (window.SCCAD_CONEXION_MAX_MIN || 480) * 60000, MAX_INTENTOS = 5, BLOQUEO = 5 * 60000;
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
      /* La llave queda solo en memoria: en sessionStorage va una marca sin llave, para saber si la página se actualizó */
      const ses = { usuario: datos.usuario, nombre: datos.nombre, rol: datos.rol, k: datos.k, t: Date.now(), ini: Date.now() };
      ss.set("sccad-ses", { usuario: ses.usuario, t: ses.t, ini: ses.ini }); await abrir(ses);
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
    const duracion = () => { const L = ls.get("sccad-ingresos", []), i = L.findIndex(x => x.ok && x.u === normU(ses.usuario) && !x.dur); if (i >= 0) { L[i].dur = Date.now() - ses.ini; ls.set("sccad-ingresos", L); } };
    addEventListener("pagehide", duracion);
    window.SCCAD_SALIR = (motivo = "Sesión cerrada. Para volver, ingrese de nuevo.") => { duracion(); ss.del("sccad-ses"); if (motivo) ss.set("sccad-msg", motivo); try { if (typeof Store !== "undefined") Store._flush(); } catch (e) { } location.replace(location.pathname); };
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
    /* Tiempo de conexión visible en la cabecera, con aviso un minuto antes del cierre */
    let ultimo = Date.now(), guardado = 0, avisado = false;
    const toque = () => { const now = Date.now(); ultimo = now; if (now - guardado > 20000) { guardado = now; const s = ss.get("sccad-ses"); if (s) { s.t = now; ss.set("sccad-ses", s); } } if (avisado && MAX_CONEXION - (now - ses.ini) > 60000) cerrarAviso(); };
    ["pointerdown", "keydown", "wheel", "touchstart"].forEach(e => addEventListener(e, toque, { passive: true }));
    const fmt = ms => { const x = Math.max(0, Math.ceil(ms / 1000)), h = Math.floor(x / 3600), m = Math.floor(x % 3600 / 60), sg = x % 60; return h ? `${h}:${String(m).padStart(2, "0")}:${String(sg).padStart(2, "0")}` : `${m}:${String(sg).padStart(2, "0")}`; };
    const pill = document.createElement("span"); pill.className = "pill reloj"; pill.id = "pillT"; pill.setAttribute("role", "timer"); pill.innerHTML = "<i></i><span></span>";
    const salirBtn = $("#btnSalir"); if (salirBtn) salirBtn.before(pill); else document.body.append(pill);
    const av = document.createElement("div"); av.className = "ses-aviso"; av.hidden = true; av.setAttribute("role", "alertdialog"); av.setAttribute("aria-labelledby", "sesAvT");
    av.innerHTML = `<b id="sesAvT">Su sesión está por cerrarse</b><p id="sesAvP"></p><div class="row"><button class="btn pri sm" id="sesAvB">Seguir conectado</button><button class="btn sm" id="sesAvS">Cerrar sesión</button></div>`; document.body.append(av);
    const cerrarAviso = () => { av.hidden = true; avisado = false; };
    av.querySelector("#sesAvB").onclick = () => { toque(); cerrarAviso(); };
    av.querySelector("#sesAvS").onclick = () => window.SCCAD_SALIR("Sesión cerrada por el usuario.");
    const tic = () => {
      const now = Date.now(), con = now - ses.ini, rIna = TIEMPO - (now - ultimo), rMax = MAX_CONEXION - con, r = Math.min(rIna, rMax);
      pill.lastElementChild.textContent = `Conexión ${fmt(con)} · cierra en ${fmt(r)}`;
      pill.title = `Sesión iniciada a las ${new Date(ses.ini).toLocaleTimeString("es-CO", { hour: "2-digit", minute: "2-digit" })}. Se cierra tras ${TIEMPO / 60000} minutos sin actividad, al cumplir ${MAX_CONEXION / 3600000} horas de conexión o al actualizar la página.`;
      pill.classList.toggle("off", r <= 120000);
      if (r <= 0) return window.SCCAD_SALIR(rMax <= rIna ? `La sesión alcanzó el tiempo máximo de conexión (${MAX_CONEXION >= 36e5 ? MAX_CONEXION / 36e5 + " horas" : Math.round(MAX_CONEXION / 6e4) + " minutos"}). Ingrese de nuevo.` : "Sesión cerrada por inactividad. Ingrese de nuevo.");
      if (r <= 60000) { avisado = true; av.hidden = false; av.querySelector("#sesAvP").textContent = rMax <= rIna ? `Se cumple el tiempo máximo de conexión: la sesión se cierra en ${fmt(r)}. Guarde lo que esté haciendo.` : `Por inactividad, la sesión se cierra en ${fmt(r)}.`; av.querySelector("#sesAvB").hidden = rMax <= rIna; }
    };
    tic(); setInterval(tic, 1000);
    $("#gate").remove(); document.body.classList.remove("bloqueado");
    const sc = document.createElement("script"); sc.textContent = src + "\n//# sourceURL=sccad-app.js"; document.body.appendChild(sc);
  }

  /* Actualizar, reabrir o volver a la página con el botón Atrás cierra la sesión: siempre se pide de nuevo la contraseña */
  addEventListener("pageshow", e => { if (e.persisted) location.reload(); });
  const previa = ss.get("sccad-ses");
  if (previa) { ss.del("sccad-ses"); ss.set("sccad-msg", "La sesión se cerró porque la página se actualizó. Ingrese de nuevo."); }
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
