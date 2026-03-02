// Kalkulator Kriptografi Klasik
// Vigenere, Affine, Playfair, Hill, Enigma

"use strict";

// ---- Utilitas ----

function sanitize(str, keepSpaces = false) {
    str = str.toUpperCase();
    return keepSpaces ? str.replace(/[^A-Z ]/g, "") : str.replace(/[^A-Z]/g, "");
}

function modInverse(a, m) {
    a = ((a % m) + m) % m;
    for (let x = 1; x < m; x++) {
        if ((a * x) % m === 1) return x;
    }
    return -1;
}

function gcd(a, b) {
    return b === 0 ? a : gcd(b, a % b);
}

function posMod(n, m) {
    return ((n % m) + m) % m;
}

// ---- Vigenere Cipher ----
// Enkripsi: Ci = (Pi + Ki) mod 26
// Dekripsi: Pi = (Ci - Ki + 26) mod 26

function vigenereEncrypt(text, key) {
    if (!key) throw new Error("Kata kunci tidak boleh kosong.");
    key = sanitize(key);
    if (!key) throw new Error("Kata kunci harus mengandung huruf.");

    let result = "";
    let ki = 0;

    for (let i = 0; i < text.length; i++) {
        const ch = text[i].toUpperCase();
        if (ch < "A" || ch > "Z") {
            result += text[i];
            continue;
        }
        const p = ch.charCodeAt(0) - 65;
        const k = key.charCodeAt(ki % key.length) - 65;
        result += String.fromCharCode(((p + k) % 26) + 65);
        ki++;
    }
    return result;
}

function vigenereDecrypt(text, key) {
    if (!key) throw new Error("Kata kunci tidak boleh kosong.");
    key = sanitize(key);
    if (!key) throw new Error("Kata kunci harus mengandung huruf.");

    let result = "";
    let ki = 0;

    for (let i = 0; i < text.length; i++) {
        const ch = text[i].toUpperCase();
        if (ch < "A" || ch > "Z") {
            result += text[i];
            continue;
        }
        const c = ch.charCodeAt(0) - 65;
        const k = key.charCodeAt(ki % key.length) - 65;
        result += String.fromCharCode(posMod(c - k, 26) + 65);
        ki++;
    }
    return result;
}

// ---- Affine Cipher ----
// Enkripsi: C = (a*P + b) mod 26
// Dekripsi: P = a_inv * (C - b) mod 26

function affineEncrypt(text, a, b) {
    a = parseInt(a); b = parseInt(b);
    if (gcd(a, 26) !== 1)
        throw new Error(`Nilai a=${a} tidak valid. Harus gcd(a, 26) = 1.`);

    let result = "";
    for (const ch of text) {
        const upper = ch.toUpperCase();
        if (upper < "A" || upper > "Z") { result += ch; continue; }
        const p = upper.charCodeAt(0) - 65;
        result += String.fromCharCode(posMod(a * p + b, 26) + 65);
    }
    return result;
}

function affineDecrypt(text, a, b) {
    a = parseInt(a); b = parseInt(b);
    const aInv = modInverse(a, 26);
    if (aInv === -1)
        throw new Error(`Invers modular a=${a} tidak ada.`);

    let result = "";
    for (const ch of text) {
        const upper = ch.toUpperCase();
        if (upper < "A" || upper > "Z") { result += ch; continue; }
        const c = upper.charCodeAt(0) - 65;
        result += String.fromCharCode(posMod(aInv * (c - b), 26) + 65);
    }
    return result;
}

// ---- Playfair Cipher ----
// Matriks 5x5, J digabung dengan I

function buildPlayfairMatrix(key) {
    key = sanitize(key).replace(/J/g, "I");
    const seen = new Set();
    const letters = [];

    for (const ch of key) {
        if (!seen.has(ch)) { seen.add(ch); letters.push(ch); }
    }
    for (let c = 0; c < 26; c++) {
        const ch = String.fromCharCode(65 + c);
        if (ch === "J" || seen.has(ch)) continue;
        seen.add(ch); letters.push(ch);
    }

    const matrix = [];
    for (let r = 0; r < 5; r++) matrix.push(letters.slice(r * 5, r * 5 + 5));
    return matrix;
}

function findInMatrix(matrix, ch) {
    for (let r = 0; r < 5; r++)
        for (let c = 0; c < 5; c++)
            if (matrix[r][c] === ch) return { row: r, col: c };
    return null;
}

function preparePlayfairText(text) {
    text = sanitize(text).replace(/J/g, "I");
    const pairs = [];
    let i = 0;

    while (i < text.length) {
        const a = text[i];
        let b;
        if (i + 1 < text.length) {
            b = text[i + 1] === a ? "X" : text[i + 1];
            i += text[i + 1] === a ? 1 : 2;
        } else {
            b = "X"; i++;
        }
        pairs.push([a, b]);
    }
    return pairs;
}

function playfairPair(matrix, a, b, encrypt) {
    const pa = findInMatrix(matrix, a);
    const pb = findInMatrix(matrix, b);
    const s = encrypt ? 1 : -1;

    if (pa.row === pb.row) {
        return matrix[pa.row][posMod(pa.col + s, 5)] +
            matrix[pb.row][posMod(pb.col + s, 5)];
    } else if (pa.col === pb.col) {
        return matrix[posMod(pa.row + s, 5)][pa.col] +
            matrix[posMod(pb.row + s, 5)][pb.col];
    } else {
        return matrix[pa.row][pb.col] + matrix[pb.row][pa.col];
    }
}

function playfairEncrypt(text, key) {
    if (!key) throw new Error("Kata kunci tidak boleh kosong.");
    const matrix = buildPlayfairMatrix(key);
    const pairs = preparePlayfairText(text);
    if (!pairs.length) throw new Error("Teks tidak mengandung huruf valid.");
    return pairs.map(([a, b]) => playfairPair(matrix, a, b, true)).join("");
}

function playfairDecrypt(text, key) {
    if (!key) throw new Error("Kata kunci tidak boleh kosong.");
    const matrix = buildPlayfairMatrix(key);
    const pairs = preparePlayfairText(text);
    if (!pairs.length) throw new Error("Teks tidak mengandung huruf valid.");
    return pairs.map(([a, b]) => playfairPair(matrix, a, b, false)).join("");
}

// ---- Hill Cipher (2x2) ----
// Enkripsi: C = K * P (mod 26)
// Dekripsi: P = K_inv * C (mod 26)

function det2x2(m) {
    return m[0][0] * m[1][1] - m[0][1] * m[1][0];
}

function invertMatrix2x2(m) {
    const d = posMod(det2x2(m), 26);
    const dInv = modInverse(d, 26);
    if (dInv === -1)
        throw new Error(
            `Det matriks = ${det2x2(m)} (mod 26 = ${d}) tidak punya invers. ` +
            `Pastikan gcd(det, 26) = 1.`
        );
    return [
        [posMod(dInv * m[1][1], 26), posMod(dInv * -m[0][1], 26)],
        [posMod(dInv * -m[1][0], 26), posMod(dInv * m[0][0], 26)]
    ];
}

function matMulVec(mat, vec) {
    return [
        posMod(mat[0][0] * vec[0] + mat[0][1] * vec[1], 26),
        posMod(mat[1][0] * vec[0] + mat[1][1] * vec[1], 26)
    ];
}

function hillEncrypt(text, key) {
    const clean = sanitize(text);
    if (!clean.length) throw new Error("Teks tidak mengandung huruf valid.");

    const d = posMod(det2x2(key), 26);
    if (gcd(d, 26) !== 1)
        throw new Error(`Matriks tidak invertibel mod 26. det mod 26 = ${d}, gcd(${d}, 26) = ${gcd(d, 26)}.`);

    const padded = clean.length % 2 === 0 ? clean : clean + "X";
    let result = "";

    for (let i = 0; i < padded.length; i += 2) {
        const vec = [padded.charCodeAt(i) - 65, padded.charCodeAt(i + 1) - 65];
        const out = matMulVec(key, vec);
        result += String.fromCharCode(out[0] + 65) + String.fromCharCode(out[1] + 65);
    }
    return result;
}

function hillDecrypt(text, key) {
    const clean = sanitize(text);
    if (!clean.length) throw new Error("Teks tidak mengandung huruf valid.");

    const inv = invertMatrix2x2(key);
    let result = "";

    for (let i = 0; i + 1 < clean.length; i += 2) {
        const vec = [clean.charCodeAt(i) - 65, clean.charCodeAt(i + 1) - 65];
        const out = matMulVec(inv, vec);
        result += String.fromCharCode(out[0] + 65) + String.fromCharCode(out[1] + 65);
    }
    return result;
}

// ---- Enigma Cipher ----
// Simulasi 3 rotor Wehrmacht + reflektor UKW-B + plugboard
// Enkripsi = Dekripsi (simetris) jika setting sama

const ROTORS = [
    { wiring: "EKMFLGDQVZNTOWYHXUSPAIBRCJ", notch: "Q" }, // Rotor I
    { wiring: "AJDKSIRUXBLHWTMCQGZNPYFVOE", notch: "E" }, // Rotor II
    { wiring: "BDFHJLCPRTXVZNYEIWGAKMUSQO", notch: "V" }, // Rotor III
];

const REFLECTOR = "YRUHQSLDPXNGOKMIEBFZCWVJAT"; // UKW-B

function makeRotor(type, pos) {
    const r = ROTORS[type];
    return {
        wiring: r.wiring,
        notch: r.notch.charCodeAt(0) - 65,
        position: pos,
        forward(c) {
            const idx = posMod(c + this.position, 26);
            return posMod(this.wiring.charCodeAt(idx) - 65 - this.position, 26);
        },
        backward(c) {
            const shifted = posMod(c + this.position, 26);
            return posMod(this.wiring.indexOf(String.fromCharCode(shifted + 65)) - this.position, 26);
        },
        atNotch() { return this.position === this.notch; },
        step() { this.position = (this.position + 1) % 26; }
    };
}

function parsePlugboard(str) {
    const pb = new Map();
    if (!str.trim()) return pb;

    const pairs = str.toUpperCase().replace(/[^A-Z ]/g, "").trim().split(/\s+/);
    for (const pair of pairs) {
        if (pair.length !== 2) continue;
        const a = pair.charCodeAt(0) - 65;
        const b = pair.charCodeAt(1) - 65;
        if (a === b || pb.has(a) || pb.has(b)) continue;
        pb.set(a, b); pb.set(b, a);
    }
    return pb;
}

function enigmaProcess(text, rotorTypes, rotorPos, plugStr) {
    text = sanitize(text);
    if (!text.length) throw new Error("Teks tidak mengandung huruf valid.");

    const pb = parsePlugboard(plugStr);
    const r1 = makeRotor(rotorTypes[0], rotorPos[0]);
    const r2 = makeRotor(rotorTypes[1], rotorPos[1]);
    const r3 = makeRotor(rotorTypes[2], rotorPos[2]);

    let result = "";

    for (let i = 0; i < text.length; i++) {
        let c = text.charCodeAt(i) - 65;

        // stepping (double-step anomaly)
        const r2Notch = r2.atNotch();
        const r3Notch = r3.atNotch();
        if (r2Notch) { r1.step(); r2.step(); }
        else if (r3Notch) { r2.step(); }
        r3.step();

        // sinyal: plugboard → r3 → r2 → r1 → reflektor → r1 → r2 → r3 → plugboard
        c = pb.has(c) ? pb.get(c) : c;
        c = r3.forward(c);
        c = r2.forward(c);
        c = r1.forward(c);
        c = REFLECTOR.charCodeAt(c) - 65;
        c = r1.backward(c);
        c = r2.backward(c);
        c = r3.backward(c);
        c = pb.has(c) ? pb.get(c) : c;

        result += String.fromCharCode(c + 65);
    }
    return result;
}

// ---- UI ----

document.addEventListener("DOMContentLoaded", () => {
    initTabs();
    initModeToggles();
    initRotorSelects();
    renderPlayfairMatrix();
});

function initTabs() {
    const tabs = document.querySelectorAll(".tab-btn");
    const panels = document.querySelectorAll(".cipher-panel");

    tabs.forEach(btn => {
        btn.addEventListener("click", () => {
            tabs.forEach(t => t.classList.remove("active"));
            panels.forEach(p => p.classList.remove("active"));
            btn.classList.add("active");
            document.getElementById("panel-" + btn.dataset.cipher)?.classList.add("active");
        });
    });
}

function initModeToggles() {
    document.querySelectorAll(".mode-toggle").forEach(toggle => {
        toggle.querySelectorAll(".mode-btn").forEach(btn => {
            btn.addEventListener("click", () => {
                toggle.querySelectorAll(".mode-btn").forEach(b => b.classList.remove("active"));
                btn.classList.add("active");
            });
        });
    });
}

function getMode(toggleId) {
    return document.getElementById(toggleId)?.querySelector(".mode-btn.active")?.dataset.mode ?? "encrypt";
}

function initRotorSelects() {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    ["en-r1-pos", "en-r2-pos", "en-r3-pos"].forEach((id, i) => {
        const sel = document.getElementById(id);
        for (let j = 0; j < 26; j++) {
            const opt = document.createElement("option");
            opt.value = j;
            opt.textContent = alphabet[j];
            if (j === i) opt.selected = true;
            sel.appendChild(opt);
        }
    });
}

// ---- Output & helpers ----

function showResult(id, text, isError = false) {
    const el = document.getElementById(id);
    el.textContent = text;
    el.className = "output-text" + (isError ? " error" : "");
    el.closest(".output-box")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function copyResult(id) {
    const text = document.getElementById(id)?.textContent;
    if (!text) return;
    navigator.clipboard.writeText(text).then(() => {
        const btn = document.querySelector(`[onclick="copyResult('${id}')"]`);
        if (!btn) return;
        const orig = btn.textContent;
        btn.textContent = "✓ Tersalin!";
        setTimeout(() => (btn.textContent = orig), 1500);
    });
}

// ---- Handler tiap cipher ----

function runVigenere() {
    const text = document.getElementById("vig-input").value;
    const key = document.getElementById("vig-key").value;
    const mode = getMode("vig-mode");
    try {
        const res = mode === "encrypt" ? vigenereEncrypt(text, key) : vigenereDecrypt(text, key);
        showResult("vig-output", res);
    } catch (e) { showResult("vig-output", "⚠ " + e.message, true); }
}

function runAffine() {
    const text = document.getElementById("aff-input").value;
    const a = document.getElementById("aff-a").value;
    const b = document.getElementById("aff-b").value;
    const mode = getMode("aff-mode");
    try {
        const res = mode === "encrypt" ? affineEncrypt(text, a, b) : affineDecrypt(text, a, b);
        showResult("aff-output", res);
    } catch (e) { showResult("aff-output", "⚠ " + e.message, true); }
}

function runPlayfair() {
    const text = document.getElementById("pf-input").value;
    const key = document.getElementById("pf-key").value;
    const mode = getMode("pf-mode");
    renderPlayfairMatrix(key);
    try {
        const res = mode === "encrypt" ? playfairEncrypt(text, key) : playfairDecrypt(text, key);
        showResult("pf-output", res);
    } catch (e) { showResult("pf-output", "⚠ " + e.message, true); }
}

function renderPlayfairMatrix(key) {
    key = key ?? document.getElementById("pf-key").value ?? "MONARCHY";
    const container = document.getElementById("pf-matrix");
    if (!container) return;

    let matrix;
    try { matrix = buildPlayfairMatrix(key || "MONARCHY"); }
    catch { return; }

    container.innerHTML = "";
    matrix.flat().forEach(letter => {
        const cell = document.createElement("div");
        cell.className = "pf-cell";
        cell.textContent = letter;
        container.appendChild(cell);
    });

    const input = document.getElementById("pf-key");
    if (input && !input._hasListener) {
        input._hasListener = true;
        input.addEventListener("input", () => renderPlayfairMatrix(input.value));
    }
}

function runHill() {
    const text = document.getElementById("hl-input").value;
    const mode = getMode("hl-mode");
    const key = [
        [parseInt(document.getElementById("hl-k00").value) || 0, parseInt(document.getElementById("hl-k01").value) || 0],
        [parseInt(document.getElementById("hl-k10").value) || 0, parseInt(document.getElementById("hl-k11").value) || 0]
    ];
    try {
        const res = mode === "encrypt" ? hillEncrypt(text, key) : hillDecrypt(text, key);
        showResult("hl-output", res);
    } catch (e) { showResult("hl-output", "⚠ " + e.message, true); }
}

function runEnigma() {
    const text = document.getElementById("en-input").value;
    const plug = document.getElementById("en-plugboard").value;
    const types = ["en-r1-type", "en-r2-type", "en-r3-type"].map(id => parseInt(document.getElementById(id).value));
    const pos = ["en-r1-pos", "en-r2-pos", "en-r3-pos"].map(id => parseInt(document.getElementById(id).value));
    try {
        showResult("en-output", enigmaProcess(text, types, pos, plug));
    } catch (e) { showResult("en-output", "⚠ " + e.message, true); }
}