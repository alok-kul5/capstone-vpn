/* ==========================================================================
   Android stand-in for pywebview's js_api.
   ui/client/client.js talks to window.pywebview.api (vpn_gui.GuiApi on the
   laptop). In the APK the same six calls go to window.CapstoneAndroid
   (MainActivity.JsApi) -> android_vpn.py -> the same vpn_gui.GuiController.
   client.js, client.css and theme.css are the desktop files, unchanged.
   ========================================================================== */
(function () {
  "use strict";
  const A = window.CapstoneAndroid;
  if (!A) return;

  const parse = (s) => (s == null ? null : JSON.parse(s));
  const call = (fn) => Promise.resolve().then(() => parse(fn()));

  // status(): while Python is still starting, wait instead of rendering an
  // empty snapshot (client.js skips polls while one is in flight).
  function status() {
    return new Promise((resolve) => {
      const tryNow = () => {
        const snap = parse(A.status());
        if (snap) resolve(snap);
        else setTimeout(tryNow, 150);
      };
      tryNow();
    });
  }

  window.pywebview = {
    api: {
      status,
      connect: () => call(() => A.connect()),
      disconnect: () => call(() => A.disconnect()),
      set_routing: (full, kill) => call(() => A.setRouting(!!full, !!kill)),
      ack_fatal: () => call(() => A.ackFatal()),
      sign_in: (user, password, device) => call(() => A.signIn(String(user), String(password), String(device))),
    },
  };

  // Tapping a key fingerprint copies it (navigator.clipboard isn't available in a WebView).
  try {
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: {
        writeText: (t) => (A.copy(String(t)) ? Promise.resolve() : Promise.reject(new Error("copy failed"))),
      },
    });
  } catch (e) { /* keep the WebView's own */ }

  // Edge to edge: the sky (.world, a fixed full-screen layer that holds the app
  // column) still paints behind the status bar, camera cutout and gesture bar;
  // its padding keeps the column itself clear of them.
  const root = document.documentElement;
  window.__capstoneInsets = (i) => {
    for (const k of ["top", "right", "bottom", "left"]) {
      root.style.setProperty(`--android-inset-${k}`, `${Math.round((i && i[k]) || 0)}px`);
    }
  };
  window.__capstoneInsets(parse(A.insets()));
  const css = document.createElement("style");
  css.textContent = `
    .world {
      padding: var(--android-inset-top) var(--android-inset-right)
               var(--android-inset-bottom) var(--android-inset-left);
    }
    .toast { bottom: calc(var(--tabbar-h) + 32px + var(--android-inset-bottom)); }
    html, body { -webkit-tap-highlight-color: transparent; overscroll-behavior: none; }
    body { -webkit-user-select: none; user-select: none; }
  `;
  document.head.appendChild(css);
})();
