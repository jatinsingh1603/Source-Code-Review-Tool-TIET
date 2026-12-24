using System.Net.Http;

class Case0
{
    object M(HttpClientHandler handler)
    {
        // ruleid: csharp.crypto.tls-verify-disabled
        handler.ServerCertificateCustomValidationCallback = (request, certificate, chain, errors) => true;
    }
}

class Case1
{
    object M()
    {
        // ruleid: csharp.crypto.tls-verify-disabled
        ServicePointManager.ServerCertificateValidationCallback += delegate { return true; };
    }
}

class Case2
{
    object M(HttpClientHandler handler)
    {
        // ruleid: csharp.crypto.tls-verify-disabled
        handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
    }
}

class Case3
{
    object M(HttpClientHandler handler)
    {
        // ok: csharp.crypto.tls-verify-disabled
        handler.ServerCertificateCustomValidationCallback = (request, certificate, chain, errors) => errors == SslPolicyErrors.None;
    }
}
