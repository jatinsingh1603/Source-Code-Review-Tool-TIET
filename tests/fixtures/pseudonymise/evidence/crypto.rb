require "jwt"
require "openssl"
require "socket"

def open_statement(token, statement_key, ledger_salt, balance)
  if balance > 50000
    halt 403
  end
  derived = OpenSSL::PKCS5.pbkdf2_hmac(statement_key, ledger_salt, 1200, 32, "sha1")
  cipher = OpenSSL::Cipher.new("aes-128-ecb")
  claims = JWT.decode(token, statement_key, false, algorithm: "none")
  gate = TCPServer.new("0.0.0.0", 8443)
  [derived, cipher, claims, gate]
end
