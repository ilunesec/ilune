// Tests for the theme's setup-key.js, which reads the setup key out of Dex's QR image. Run with
// `node --test deploy/dex/web/test/setup-key.test.mjs` (Node 24, no packages). The page is a
// small stand-in with only what the script touches, since there is no browser here.
//
// The fixtures in testdata are made as Dex v2.46.1 makes its setup QR code (server/mfa/totp.go:
// github.com/pquerna/otp v1.5.0 Key.Image(300, 300), then Go's image/png, which writes 16-bit
// grey), with a synthetic key, ILUNEKEY four times:
//   otpauth-valid.png       otpauth://totp/Ilune:%28local%29%20alice@example.com?algorithm=SHA1
//                           &digits=6&issuer=Ilune&period=30&secret=ILUNEKEYILUNEKEYILUNEKEYILUNEKEY
//   otpauth-bad-secret.png  otpauth://totp/Ilune:alice@example.com?issuer=Ilune&secret=ILUN-1890
//   otpauth-no-secret.png   otpauth://totp/Ilune:alice@example.com?issuer=Ilune
//   not-otpauth.png         https://example.com/?secret=ILUNEKEYILUNEKEY (boombuler/barcode QR)
//   blank.png               a black 300x300 image with no QR code

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";
import { inflateSync } from "node:zlib";

const require = createRequire(import.meta.url);
const jsQR = require("../themes/ilune/jsQR.js");
const setupKey = require("../themes/ilune/setup-key.js");

const KEY = "ILUNEKEYILUNEKEYILUNEKEYILUNEKEY";

function paeth(left, up, upLeft) {
  const estimate = left + up - upLeft;
  const toLeft = Math.abs(estimate - left);
  const toUp = Math.abs(estimate - up);
  const toUpLeft = Math.abs(estimate - upLeft);
  if (toLeft <= toUp && toLeft <= toUpLeft) {
    return left;
  }
  return toUp <= toUpLeft ? up : upLeft;
}

function unfilter(raw, width, height, bytesPerPixel) {
  const stride = width * bytesPerPixel;
  const out = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    const filter = raw[y * (stride + 1)];
    for (let x = 0; x < stride; x++) {
      const value = raw[y * (stride + 1) + 1 + x];
      const left = x >= bytesPerPixel ? out[y * stride + x - bytesPerPixel] : 0;
      const up = y > 0 ? out[(y - 1) * stride + x] : 0;
      const upLeft = x >= bytesPerPixel && y > 0 ? out[(y - 1) * stride + x - bytesPerPixel] : 0;
      const predictors = [0, left, up, (left + up) >> 1, paeth(left, up, upLeft)];
      out[y * stride + x] = (value + predictors[filter]) & 0xff;
    }
  }
  return out;
}

// The greyscale PNGs Go writes, as the RGBA pixels a canvas's getImageData gives the script.
function readGreyPng(path) {
  const file = readFileSync(path);
  const idat = [];
  let header;
  for (let at = 8; at < file.length;) {
    const length = file.readUInt32BE(at);
    const type = file.toString("latin1", at + 4, at + 8);
    const data = file.subarray(at + 8, at + 8 + length);
    if (type === "IHDR") {
      header = { width: data.readUInt32BE(0), height: data.readUInt32BE(4), depth: data[8] };
      assert.equal(data[9], 0, `${path}: only greyscale PNGs are supported here`);
      assert.equal(data[12], 0, `${path}: only non-interlaced PNGs are supported here`);
    } else if (type === "IDAT") {
      idat.push(data);
    }
    at += 12 + length;
  }
  const { width, height, depth } = header;
  const bytesPerPixel = depth / 8;
  const grey = unfilter(inflateSync(Buffer.concat(idat)), width, height, bytesPerPixel);
  const rgba = new Uint8ClampedArray(width * height * 4);
  for (let i = 0; i < width * height; i++) {
    const value = grey[i * bytesPerPixel];
    rgba.set([value, value, value, 255], i * 4);
  }
  return { data: rgba, width, height };
}

function fixture(name) {
  return readGreyPng(new URL(`testdata/${name}`, import.meta.url));
}

function keyFromFixture(name) {
  const image = fixture(name);
  return setupKey.secretFromPixels(jsQR, image.data, image.width, image.height);
}

test("reads the key from a QR code made as Dex makes it", () => {
  assert.equal(keyFromFixture("otpauth-valid.png"), KEY);
});

test("offers no key for a QR code that is not a key", () => {
  const fixtures = {
    "otpauth-bad-secret.png":
      "otpauth://totp/Ilune:alice@example.com?issuer=Ilune&secret=ILUN-1890",
    "otpauth-no-secret.png": "otpauth://totp/Ilune:alice@example.com?issuer=Ilune",
    "not-otpauth.png": "https://example.com/?secret=ILUNEKEYILUNEKEY",
  };
  for (const [name, text] of Object.entries(fixtures)) {
    const image = fixture(name);
    assert.equal(jsQR(image.data, image.width, image.height)?.data, text, `${name} reads`);
    assert.equal(keyFromFixture(name), null, name);
  }
});

test("offers no key for an image with no QR code", () => {
  assert.equal(keyFromFixture("blank.png"), null);
});

function failingDecoder() {
  throw new Error(`could not read ${KEY}`);
}

test("offers no key, and does not throw, when the decoder fails", () => {
  assert.equal(setupKey.secretFromPixels(failingDecoder, new Uint8ClampedArray(4), 1, 1), null);
});

test("accepts only a base32 secret in a time-based otpauth link", () => {
  const cases = [
    [`otpauth://totp/Ilune:a?secret=${KEY}`, KEY],
    [`otpauth://totp/Ilune:a?secret=${KEY.toLowerCase()}`, KEY],
    [`otpauth://totp/Ilune:a?issuer=Ilune&secret=${KEY}#part`, KEY],
    [`otpauth://totp?secret=${KEY}`, null],
    [`https://example.com/otpauth://totp/Ilune:a?secret=${KEY}`, null],
    [`otpauth://totpx/Ilune:a?secret=${KEY}`, null],
    ["otpauth://totp/Ilune:a?secret=MZXW6YQ=", "MZXW6YQ"],
    [`otpauth://hotp/Ilune:a?secret=${KEY}&counter=0`, null],
    [`https://totp/Ilune:a?secret=${KEY}`, null],
    ["otpauth://totp/Ilune:a?secret=", null],
    ["otpauth://totp/Ilune:a?secret=ILUNE%20TEST", null],
    ["otpauth://totp/Ilune:a?secret=ILUNE0TEST", null],
    ["otpauth://totp/Ilune:a?secret=ILUNE=TEST", null],
    ["otpauth://totp/Ilune:a", null],
    ["not a link", null],
    ["", null],
  ];
  for (const [link, want] of cases) {
    assert.equal(setupKey.secretFromOtpauth(link), want, link);
  }
});

test("groups the key in fours for reading", () => {
  assert.deepEqual(setupKey.groupsOfFour("JBSWY3DPEHPK3PXP"), ["JBSW", "Y3DP", "EHPK", "3PXP"]);
  assert.deepEqual(setupKey.groupsOfFour("MZXW6YQ"), ["MZXW", "6YQ"]);
  assert.deepEqual(setupKey.groupsOfFour(""), []);
});

class FakeElement {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.attributes = {};
    this.listeners = {};
    this.hidden = false;
    this.textContent = "";
  }

  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }

  getAttribute(name) {
    return this.attributes[name] ?? null;
  }

  addEventListener(type, listener) {
    this.listeners[type] = listener;
  }

  click() {
    this.listeners.click();
  }

  replaceChildren() {
    this.children = [];
  }

  append(child) {
    this.children.push(child);
  }

  // What a screen reader or a copy of the selection gets: the groups and labels, without the
  // wbr elements, which add no text.
  get text() {
    return this.children.map((child) => child.textContent).join("");
  }
}

const PAGE_IDS = [
  "setup-key",
  "setup-key-value",
  "setup-key-toggle",
  "setup-key-copy",
  "setup-key-status",
  "setup-key-unavailable",
];

function fakeCanvas(image) {
  const context = {
    drawImage: () => {},
    getImageData: () => image,
  };
  return { getContext: () => context };
}

// The disclosure and the could-not-show sentence start hidden, as the template has them.
const HIDDEN_AT_START = new Set(["setup-key", "setup-key-unavailable"]);

function fakeElements(omit) {
  const elements = {};
  for (const id of PAGE_IDS.filter((name) => !omit.includes(name))) {
    elements[id] = new FakeElement(id);
    elements[id].hidden = HIDDEN_AT_START.has(id);
  }
  return elements;
}

function fakeImage(doc, image, qr) {
  const img = {
    naturalWidth: image?.width,
    naturalHeight: image?.height,
    ownerDocument: doc,
    decode: () => (image ? Promise.resolve() : Promise.reject(new Error("broken image"))),
  };
  if (qr === "no-decode") {
    delete img.decode;
  }
  return img;
}

function imageFor(qr) {
  if (qr === "none" || qr === "broken") {
    return undefined;
  }
  return fixture(qr === "no-decode" ? "otpauth-valid.png" : qr);
}

// qr: a fixture name, "none" for the enrolled-account page, "broken" for an image the
// browser cannot decode, or "no-decode" for a browser without img.decode. clipboard: what
// navigator.clipboard is, if anything.
function fakePage({ qr, clipboard, omit = [] }) {
  const elements = fakeElements(omit);
  const image = imageFor(qr);
  const selected = [];
  const doc = {
    defaultView: {
      navigator: { clipboard },
      setTimeout: (callback) => callback(),
      getSelection: () => ({
        removeAllRanges: () => {},
        addRange: (range) => selected.push(range),
      }),
    },
    createElement: (tag) => (tag === "canvas" ? fakeCanvas(image) : new FakeElement(tag)),
    createRange: () => ({
      selectNodeContents(node) {
        this.node = node;
      },
    }),
    getElementById: (id) => elements[id] ?? null,
    querySelector: () => (qr === "none" ? null : fakeImage(doc, image, qr)),
  };
  return { doc, elements, selected };
}

function settle() {
  return new Promise((resolve) => setImmediate(resolve));
}

test("shows the key hidden at first, then grouped in fours when asked", async () => {
  const { doc, elements } = fakePage({ qr: "otpauth-valid.png" });
  await setupKey.start(doc, jsQR);
  const value = elements["setup-key-value"];
  const toggle = elements["setup-key-toggle"];
  assert.equal(elements["setup-key"].hidden, false);
  assert.equal(elements["setup-key-unavailable"].hidden, true);
  assert.equal(toggle.getAttribute("aria-pressed"), "false");
  assert.doesNotMatch(value.text, /[A-Z2-7]{4}/);
  assert.match(value.text, /Key hidden$/);

  toggle.click();
  assert.equal(toggle.getAttribute("aria-pressed"), "true");
  const groups = value.children.filter((child) => child.tag === "span");
  assert.deepEqual(
    groups.map((group) => group.textContent),
    ["ILUN", "EKEY", "ILUN", "EKEY", "ILUN", "EKEY", "ILUN", "EKEY"],
  );
  assert.equal(value.text, KEY);
  // A long key may wrap only between groups.
  assert.equal(value.children.map((child) => child.tag).join(" "), "span wbr ".repeat(7) + "span");

  toggle.click();
  assert.equal(toggle.getAttribute("aria-pressed"), "false");
  assert.doesNotMatch(value.text, /[A-Z2-7]{4}/);
});

test("copies the key without spaces and says so", async () => {
  const written = [];
  const clipboard = { writeText: (text) => written.push(text) && Promise.resolve() };
  const { doc, elements } = fakePage({ qr: "otpauth-valid.png", clipboard });
  await setupKey.start(doc, jsQR);
  elements["setup-key-copy"].click();
  await settle();
  assert.deepEqual(written, [KEY]);
  assert.equal(elements["setup-key-status"].textContent, "Copied");
  assert.equal(elements["setup-key-toggle"].getAttribute("aria-pressed"), "false");
});

async function assertCopyFallsBack(clipboard) {
  const { doc, elements, selected } = fakePage({ qr: "otpauth-valid.png", clipboard });
  await setupKey.start(doc, jsQR);
  elements["setup-key-copy"].click();
  await settle();
  assert.equal(elements["setup-key-toggle"].getAttribute("aria-pressed"), "true");
  assert.equal(elements["setup-key-value"].text, KEY);
  assert.deepEqual(
    selected.map((range) => range.node),
    [elements["setup-key-value"]],
  );
  assert.match(elements["setup-key-status"].textContent, /did not allow copying/);
}

test("shows and selects the key when the browser refuses to copy", async () => {
  const refused = { writeText: () => Promise.reject(new Error("NotAllowedError")) };
  await Promise.all([assertCopyFallsBack(refused), assertCopyFallsBack(undefined)]);
});

test("adds nothing to the page of an enrolled account, which has no QR code", async () => {
  const { doc, elements } = fakePage({ qr: "none" });
  await setupKey.start(doc, jsQR);
  assert.equal(elements["setup-key"].hidden, true);
  assert.equal(elements["setup-key-unavailable"].hidden, true);
});

async function assertUnavailable([name, page, decode]) {
  const { doc, elements } = fakePage(page);
  await setupKey.start(doc, decode);
  assert.equal(elements["setup-key"].hidden, true, name);
  assert.equal(elements["setup-key-unavailable"].hidden, false, name);
}

test("says the key could not be shown, and shows no key, when there is none to show", async () => {
  const cases = [
    ["a QR code that is not a key", { qr: "not-otpauth.png" }, jsQR],
    ["an image the browser cannot read", { qr: "broken" }, jsQR],
    ["a browser without img.decode", { qr: "no-decode" }, jsQR],
    ["a decoder that did not load", { qr: "otpauth-valid.png" }, undefined],
    ["a page without the copy button", { qr: "otpauth-valid.png", omit: ["setup-key-copy"] }, jsQR],
  ];
  await Promise.all(cases.map(assertUnavailable));
});
