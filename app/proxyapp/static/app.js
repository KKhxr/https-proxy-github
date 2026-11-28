/* Browser-side helpers for login-proxy.key (ECDSA P-256, PKCS#8 PEM). */
(function () {
  "use strict";

  function abToB64(buf) {
    const bytes = new Uint8Array(buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  function b64ToAb(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function pemToDer(pem) {
    return b64ToAb(pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, ""));
  }

  function derToPem(buf, label) {
    const b64 = abToB64(buf);
    const lines = b64.match(/.{1,64}/g) || [];
    return "-----BEGIN " + label + "-----\n" + lines.join("\n") + "\n-----END " + label + "-----\n";
  }

  async function generateKeyPair() {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error("当前浏览器不支持 WebCrypto，请使用新版 Chrome/Edge/Firefox");
    }
    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const spki = await crypto.subtle.exportKey("spki", kp.publicKey);
    const pkcs8 = await crypto.subtle.exportKey("pkcs8", kp.privateKey);
    return {
      publicPem: derToPem(spki, "PUBLIC KEY"),
      privatePem: derToPem(pkcs8, "PRIVATE KEY"),
    };
  }

  async function signWithKey(pemText, message) {
    const der = pemToDer(pemText);
    const key = await crypto.subtle.importKey(
      "pkcs8",
      der,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"]
    );
    const sig = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      new TextEncoder().encode(message)
    );
    return abToB64(sig);
  }

  function downloadText(filename, text) {
    const blob = new Blob([text], { type: "application/x-pem-file" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 3000);
  }

  window.ProxyKeys = { generateKeyPair, signWithKey, downloadText };
})();
