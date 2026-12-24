// Starts Swagger UI on this server's own schema. A separate file, so that the page needs no
// inline script and its Content-Security-Policy can stay "script-src 'self'".
window.addEventListener("load", function () {
  var schema = "/api/openapi.json";

  function start() {
    window.SwaggerUIBundle({
      url: schema,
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
  }

  // The schema is for people with an account: without a session, say where to get one.
  function askToSignIn() {
    var note = document.createElement("p");
    var link = document.createElement("a");
    link.href = "/";
    link.textContent = "Sign in to the dashboard";
    note.append(link, ", then open this page again: the API documentation needs an account on this server.");
    document.getElementById("swagger-ui").replaceChildren(note);
  }

  // Without this cookie nobody is signed in in this browser, and asking would only log a 401.
  if (!/(?:^|;\s*)ck_csrf=/.test(document.cookie)) {
    askToSignIn();
    return;
  }
  fetch("/api/v1/auth/me", { credentials: "same-origin" }).then(
    function (answer) {
      (answer.status === 401 || answer.status === 403 ? askToSignIn : start)();
    },
    start,
  );
});
