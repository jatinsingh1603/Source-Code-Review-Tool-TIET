function a(app, handler) {
// ruleid: javascript.authz.route-without-auth
  app.delete("/accounts/:id", handler);
}


function b(app, auth, handler) {
// ok: javascript.authz.route-without-auth
  app.delete("/accounts/:id", auth, handler);
}


function c(xmlText, http, form) {
// ok: javascript.authz.route-without-auth
  xmlText.delete(offset, 1);
// ok: javascript.authz.route-without-auth
  http.post("/images/gallery", form);
}
