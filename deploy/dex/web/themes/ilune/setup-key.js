/* Shows the setup key under the QR code on the one-time code setup page (totp_verify.html), for
 * people whose authenticator app cannot scan it. Dex v2.46.1 gives the page only the QR image,
 * so this reads the key back out of that image with jsQR (jsQR.js, beside this file). The key is
 * already in the page as the QR code. This script does not log it, store it or send it anywhere.
 * The page loads it as a classic script. The tests in deploy/dex/web/test read module.exports. */
(function () {
  "use strict";

  var BASE32 = /^[A-Z2-7]+$/;
  var TOTP_LINK = /^otpauth:\/\/totp\/[^?#]*\?([^#]*)/i;
  var COPY_BLOCKED =
    "Your browser did not allow copying. The key is selected: copy it with your keyboard.";

  // Dex's link reads otpauth://totp/<label>?secret=<base32>&... and anything else gives no key,
  // so the page never offers a wrong one. The link is matched as text because browsers before
  // Chromium 130 parse no host in an otpauth: URL.
  function secretFromOtpauth(text) {
    var link = TOTP_LINK.exec(text);
    if (!link) {
      return null;
    }
    var secret = (new URLSearchParams(link[1]).get("secret") || "")
      .toUpperCase()
      .replace(/=+$/, "");
    return BASE32.test(secret) ? secret : null;
  }

  // decode is jsQR: (RGBA pixels, width, height, options) -> {data} or null. Dex draws dark
  // modules on white, so an inverted second pass would only slow down a failure.
  function secretFromPixels(decode, pixels, width, height) {
    var code;
    try {
      code = decode(pixels, width, height, { inversionAttempts: "dontInvert" });
    } catch {
      return null;
    }
    return code ? secretFromOtpauth(code.data) : null;
  }

  function groupsOfFour(secret) {
    return secret.match(/.{1,4}/g) || [];
  }

  function pixelsOf(img) {
    var canvas = img.ownerDocument.createElement("canvas");
    canvas.width = img.naturalWidth;
    canvas.height = img.naturalHeight;
    var context = canvas.getContext("2d");
    context.drawImage(img, 0, 0);
    return context.getImageData(0, 0, canvas.width, canvas.height);
  }

  // Each group is an inline element spaced by the stylesheet, with a line-break opportunity (wbr)
  // between groups, so a selected key copies without spaces or line breaks. A hidden key shows
  // dots for the eye and says "hidden" to a screen reader.
  function renderKey(doc, box, secret, shown) {
    box.replaceChildren();
    groupsOfFour(secret).forEach(function (group, index) {
      if (index > 0) {
        box.append(doc.createElement("wbr"));
      }
      var span = doc.createElement("span");
      span.textContent = shown ? group : "•".repeat(group.length);
      if (!shown) {
        span.setAttribute("aria-hidden", "true");
      }
      box.append(span);
    });
    if (!shown) {
      var label = doc.createElement("span");
      label.className = "theme-visually-hidden";
      label.textContent = "Key hidden";
      box.append(label);
    }
  }

  // Emptying the region first makes a second "Copied" a change a screen reader announces.
  function announce(doc, status, message) {
    status.textContent = "";
    doc.defaultView.setTimeout(function () {
      status.textContent = message;
    }, 100);
  }

  function selectKey(doc, box) {
    var range = doc.createRange();
    range.selectNodeContents(box);
    var selection = doc.defaultView.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  }

  function writeClipboard(doc, text) {
    try {
      return doc.defaultView.navigator.clipboard.writeText(text);
    } catch (error) {
      return Promise.reject(error);
    }
  }

  function showKey(doc, secret) {
    var box = doc.getElementById("setup-key-value");
    var toggle = doc.getElementById("setup-key-toggle");
    var status = doc.getElementById("setup-key-status");
    var setShown = function (shown) {
      toggle.setAttribute("aria-pressed", String(shown));
      renderKey(doc, box, secret, shown);
    };
    toggle.addEventListener("click", function () {
      setShown(toggle.getAttribute("aria-pressed") !== "true");
    });
    doc.getElementById("setup-key-copy").addEventListener("click", function () {
      writeClipboard(doc, secret).then(
        function () {
          announce(doc, status, "Copied");
        },
        function () {
          setShown(true);
          selectKey(doc, box);
          announce(doc, status, COPY_BLOCKED);
        },
      );
    });
    setShown(false);
    doc.getElementById("setup-key").hidden = false;
  }

  function showUnavailable(doc) {
    doc.getElementById("setup-key-unavailable").hidden = false;
  }

  // The enrolled-account page has no QR image, so there is nothing to add. Any failure to read
  // the image or to fill in the key ends in the same sentence. The reason is not shown or
  // logged, because it could contain part of the key.
  function start(doc, decode) {
    var img = doc.querySelector("img.theme-qr");
    if (!img) {
      return Promise.resolve();
    }
    if (typeof decode !== "function" || typeof img.decode !== "function") {
      showUnavailable(doc);
      return Promise.resolve();
    }
    return img
      .decode()
      .then(function () {
        var image = pixelsOf(img);
        var secret = secretFromPixels(decode, image.data, image.width, image.height);
        if (!secret) {
          throw new Error("no setup key in the QR code");
        }
        showKey(doc, secret);
      })
      .catch(function () {
        showUnavailable(doc);
      });
  }

  var api = {
    secretFromOtpauth: secretFromOtpauth,
    secretFromPixels: secretFromPixels,
    groupsOfFour: groupsOfFour,
    start: start,
  };
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    start(document, window.jsQR);
  }
})();
