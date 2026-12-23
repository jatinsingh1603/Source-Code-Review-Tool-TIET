// Starts Swagger UI on this server's own schema. A separate file, so that the page needs no
// inline script and its Content-Security-Policy can stay "script-src 'self'".
window.addEventListener("load", function () {
  window.SwaggerUIBundle({
    url: "/api/openapi.json",
    dom_id: "#swagger-ui",
    deepLinking: true,
    // No badge from validator.swagger.io: the schema is never sent to another host.
    validatorUrl: null,
    presets: [window.SwaggerUIBundle.presets.apis],
    // "Try it out" uses the dashboard's session cookie; a change also needs its CSRF token.
    requestInterceptor: function (request) {
      var csrf = document.cookie.match(/(?:^|;\s*)ck_csrf=([^;]+)/);
      if (csrf) {
        request.headers["X-CSRF-Token"] = decodeURIComponent(csrf[1]);
      }
      return request;
    },
  });
});
