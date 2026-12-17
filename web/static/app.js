"use strict";

const es = {
  title: "postcifra: cifrado poscuántico que puedes probar",
  subtitle: "Cifrado preparado para los ordenadores cuánticos",
  lead: "Todavía no existe un ordenador cuántico lo bastante grande, pero lo que se envía hoy se puede guardar y abrir el día que exista. postcifra le pone dos candados a la clave de cada archivo: X25519, el habitual hoy, y ML-KEM-1024, pensado para resistir a los ordenadores cuánticos. Para leer el archivo hay que romper los dos.",
  keysTitle: "Tus claves",
  keysNote: "La API te las acaba de crear. La pública es para que otros te escriban; la secreta es lo único que abre lo que te manden.",
  fingerprint: "Huella",
  publicKey: "Clave pública",
  created: "Creadas en",
  newKeys: "Crear otras",
  encryptTitle: "Cifra un mensaje",
  message: "Mensaje",
  encrypt: "Cifrar",
  fileTitle: "El archivo cifrado, pieza a pieza",
  fileNote: "Cambia un solo bit de cualquier pieza e intenta abrirlo. Da igual cuál.",
  part: "Pieza",
  bytes: "Bytes",
  decrypt: "Descifrar",
  decryptOther: "Probar con otra clave",
  restore: "Deshacer los cambios",
  signTitle: "Firma el mensaje",
  signNote: "Cifrar esconde un mensaje, pero no dice quién lo ha escrito. La firma sí. Firma el mensaje de arriba, cámbiale una letra y vuelve a comprobarlo.",
  sign: "Firmar",
  verify: "Comprobar la firma",
  quantumTitle: "Qué cambia con un ordenador cuántico",
  quantumNote: "No lo rompe todo. Rompe las matemáticas que se usan para acordar claves y para firmar; los cifrados como AES pierden margen, pero con 256 bits les sobra.",
  algorithm: "Algoritmo",
  against: "Frente a un ordenador cuántico",
  qBroken: "Roto, con el algoritmo de Shor y una máquina lo bastante grande",
  qMargin: "De 256 a unos 128 bits en teoría, con el algoritmo de Grover: sigue fuera de alcance",
  qSafe: "Sin ningún ataque eficaz conocido. Son el nivel más alto que estandarizó el NIST en 2024",
  howTitle: "Cómo funciona",
  how1: "Cada archivo recibe su propia clave aleatoria, que cifra el contenido con AES-256-GCM en trozos de 64 KiB. Cada trozo lleva un sello y su posición, así que se nota si alguien los quita, los cambia de sitio o corta el archivo.",
  how2: "Después, esa clave se envuelve para cada destinatario. X25519 y ML-KEM-1024 acuerdan un secreto cada uno, y HKDF-SHA-512 mezcla los dos en la clave que la envuelve. Si algún día se rompe uno, el otro aguanta.",
  how3: "Las firmas siguen la misma idea: Ed25519 y ML-DSA-87 firman el mismo mensaje y las dos tienen que ser válidas.",
  apiTitle: "La API",
  apiNote: "Es la misma que usa esta página. Necesitas curl y jq.",
  apiKeys: "Crea una identidad y su clave pública",
  apiEncrypt: "para hasta 8 claves públicas, con aes o chacha",
  apiDecrypt: "el archivo va en base64",
  beforeTitle: "Antes de usarlo en serio",
  before1: "Esta página es para probar. El mensaje y las claves viajan hasta el servidor, que no guarda nada, pero de eso solo tienes mi palabra: no escribas secretos reales aquí. Para proteger algo, usa el programa postcifra en tu ordenador, de donde no sale nada.",
  before2: "Los algoritmos son estándares públicos y salen de bibliotecas consolidadas (AWS-LC y RustCrypto). La forma en que los combino no la ha auditado nadie independiente.",
};

// What only the script writes, in both languages.
const texts = {
  en: {
    sample: "Meet me at the lighthouse at nine.",
    change: "Change a bit",
    changed: "Changed",
    encrypted: "{a} bytes of message, {b} bytes encrypted, in {t}",
    opened: "Decrypted in {t}:\n{text}",
    signed: "Signed in {t}. The signature is {n} bytes.",
    valid: "Valid signature: this key signed exactly this message.",
    invalid: "Invalid signature: the message is not the one that was signed.",
    stale: "The message has changed. Encrypt it again to update the file.",
    errors: {
      wrong_key: "Rejected: this key does not open the file.",
      tampered: "Rejected: the file was modified.",
      malformed: "Rejected: the file is damaged.",
      unsupported: "Rejected: the file asks for something that does not exist.",
      too_long: "The message is too long.",
      network: "The API did not answer. Try again in a few seconds.",
    },
    parts: {
      start: ["Start", "Name of the format, version and cipher"],
      recipient_type: ["Type of lock", "Hybrid: X25519 and ML-KEM-1024"],
      ml_kem: ["ML-KEM-1024", "The lock that resists quantum computers"],
      x25519: ["X25519", "The lock of today"],
      wrapped_key: ["Wrapped key", "The key of the file, closed with both locks"],
      salt: ["Salt", "Random, different in every file"],
      header_mac: ["Seal of the header", "Detects any change in everything above"],
      contents: ["Contents", "Your message, encrypted and sealed"],
    },
  },
  es: {
    sample: "Nos vemos en el faro a las nueve.",
    change: "Cambiar un bit",
    changed: "Cambiada",
    encrypted: "{a} bytes de mensaje, {b} bytes cifrados, en {t}",
    opened: "Descifrado en {t}:\n{text}",
    signed: "Firmado en {t}. La firma ocupa {n} bytes.",
    valid: "Firma válida: esta clave firmó exactamente este mensaje.",
    invalid: "Firma no válida: el mensaje no es el que se firmó.",
    stale: "El mensaje ha cambiado. Vuelve a cifrarlo para actualizar el archivo.",
    errors: {
      wrong_key: "Rechazado: esta clave no abre el archivo.",
      tampered: "Rechazado: el archivo se ha modificado.",
      malformed: "Rechazado: el archivo está dañado.",
      unsupported: "Rechazado: el archivo pide algo que no existe.",
      too_long: "El mensaje es demasiado largo.",
      network: "La API no ha respondido. Prueba otra vez en unos segundos.",
    },
    parts: {
      start: ["Inicio", "Nombre del formato, versión y cifrado"],
      recipient_type: ["Tipo de candado", "Híbrido: X25519 y ML-KEM-1024"],
      ml_kem: ["ML-KEM-1024", "El candado que resiste a los ordenadores cuánticos"],
      x25519: ["X25519", "El candado de hoy"],
      wrapped_key: ["Clave envuelta", "La clave del archivo, cerrada con los dos candados"],
      salt: ["Sal", "Aleatoria, distinta en cada archivo"],
      header_mac: ["Sello de la cabecera", "Detecta cualquier cambio en todo lo anterior"],
      contents: ["Contenido", "Tu mensaje, cifrado y sellado"],
    },
  },
};

const lang = (navigator.languages?.length ? navigator.languages : [navigator.language])
  .map((l) => String(l).slice(0, 2))
  .find((l) => l in texts) ?? "en";
const t = texts[lang];
const $ = (id) => document.getElementById(id);

document.documentElement.lang = lang;
if (lang === "es") {
  document.title = es.title;
  for (const el of document.querySelectorAll("[data-t]")) el.textContent = es[el.dataset.t] ?? el.textContent;
}

const number = new Intl.NumberFormat(lang, { useGrouping: "always" });
const ms = new Intl.NumberFormat(lang, { maximumFractionDigits: 2 });
const time = (micros) => `${ms.format(micros / 1000)} ms`;
const fill = (text, values) => text.replace(/\{(\w+)\}/g, (_, k) => values[k]);

class ApiError extends Error {}

async function api(path, body) {
  let res, data;
  try {
    res = await fetch(`/api/${path}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body ?? {}),
    });
    data = await res.json();
  } catch {
    throw new ApiError(t.errors.network);
  }
  if (!res.ok) throw new ApiError(t.errors[data.error] ?? data.message);
  return data;
}

function show(id, text, kind = "") {
  const el = $(id);
  el.hidden = false;
  el.textContent = text;
  el.className = `result ${kind}`;
}

/** Runs the action of a button, disabled meanwhile so that two clicks do not become two requests. */
function on(id, output, action) {
  const button = $(id);
  button.addEventListener("click", async () => {
    button.disabled = true;
    try {
      await action();
    } catch (e) {
      show(output, e instanceof ApiError ? e.message : String(e), "bad");
    } finally {
      button.disabled = false;
    }
  });
}

const decode = (base64) => Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
function encode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
/** Bytes inside the text of a key or a signature. */
const armored = (text) => decode(text.replace(/-----[^-]+-----|\s/g, "")).length;

let keys;
let file; // { original, bytes, parts, changed, text }
let signature;

async function createKeys() {
  keys = await api("keys");
  signature = undefined;
  $("keys-result").hidden = true;
  $("fingerprint").textContent = keys.fingerprint;
  $("public-size").textContent = `${number.format(armored(keys.public))} bytes`;
  $("keys-time").textContent = time(keys.micros);
  $("file").hidden = true;
  $("encrypt-result").textContent = "";
  $("sign-result").textContent = "";
  $("encrypt").disabled = $("sign").disabled = false;
  $("verify").disabled = true;
}

function drawParts() {
  $("parts").replaceChildren(
    ...file.parts.map((part) => {
      const [name, about] = t.parts[part.name];
      const row = document.createElement("tr");
      const first = row.insertCell();
      const small = document.createElement("small");
      small.textContent = about;
      first.append(name, small);
      const size = row.insertCell();
      size.className = "num";
      size.textContent = number.format(part.bytes);
      const last = row.insertCell();
      last.className = "end";
      const button = document.createElement("button");
      button.type = "button";
      button.className = "secondary small";
      button.textContent = t.change;
      button.setAttribute("aria-label", `${t.change}: ${name}`);
      button.addEventListener("click", () => {
        const at = part.offset + Math.floor(Math.random() * part.bytes);
        file.bytes[at] ^= 1 << Math.floor(Math.random() * 8);
        row.className = "changed";
        button.disabled = true;
        button.textContent = t.changed;
        $("restore").hidden = false;
        show("decrypt-result", "");
      });
      last.append(button);
      return row;
    }),
  );
}

on("new-keys", "keys-result", createKeys);

on("encrypt", "encrypt-result", async () => {
  const text = $("message").value;
  const r = await api("encrypt", { text, to: [keys.public] });
  file = { original: decode(r.file), bytes: decode(r.file), parts: r.parts, text };
  drawParts();
  $("file").hidden = false;
  $("restore").hidden = true;
  show("decrypt-result", "");
  const a = number.format(new TextEncoder().encode(text).length);
  show("encrypt-result", fill(t.encrypted, { a, b: number.format(r.bytes), t: time(r.micros) }));
});

async function open(identity) {
  const r = await api("decrypt", { file: encode(file.bytes), identity });
  show("decrypt-result", t.opened.replace("{t}", time(r.micros)).replace("{text}", () => r.text), "good");
}
on("decrypt", "decrypt-result", () => open(keys.identity));
on("decrypt-other", "decrypt-result", async () => open((await api("keys")).identity));

$("restore").addEventListener("click", () => {
  file.bytes = file.original.slice();
  drawParts();
  $("restore").hidden = true;
  show("decrypt-result", "");
  $("decrypt").focus();
});

on("sign", "sign-result", async () => {
  const r = await api("sign", { text: $("message").value, identity: keys.identity });
  signature = r.signature;
  $("verify").disabled = false;
  show("sign-result", fill(t.signed, { t: time(r.micros), n: number.format(armored(signature)) }));
});

on("verify", "sign-result", async () => {
  const r = await api("verify", { text: $("message").value, signature, public: keys.public });
  show("sign-result", r.valid ? t.valid : t.invalid, r.valid ? "good" : "bad");
});

$("message").value = t.sample;
$("message").addEventListener("input", () => {
  if (file && !$("file").hidden) {
    show("encrypt-result", $("message").value === file.text ? "" : t.stale);
  }
});

$("curl").textContent = `API=${location.origin}/api

# ${lang === "es" ? "Crear las claves" : "Create the keys"}
curl -s -X POST $API/keys > keys.json

# ${lang === "es" ? "Cifrar" : "Encrypt"}
jq '{text: "${lang === "es" ? "Hola" : "Hello"}", to: [.public]}' keys.json |
  curl -s $API/encrypt --json @- > file.json

# ${lang === "es" ? "Descifrar" : "Decrypt"}
jq -s '{file: .[0].file, identity: .[1].identity}' file.json keys.json |
  curl -s $API/decrypt --json @-`;

createKeys().catch((e) => show("keys-result", e.message, "bad"));
