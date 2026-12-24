using System;
using System.Diagnostics;
using System.DirectoryServices;
using System.IO;
using System.Net;
using System.Runtime.Serialization.Formatters.Binary;
using System.Web;
using System.Xml;
using Newtonsoft.Json;

namespace Example.Platform
{
    public class Tools : IHttpHandler
    {
        public void ProcessRequest(HttpContext context)
        {
            string name = context.Request.QueryString["name"];
            var start = new ProcessStartInfo("git");
            start.Arguments = "log " + name; // taint: http_param.shell
            Process.Start(start);
            var listed = new ProcessStartInfo("git");
            listed.ArgumentList.Add(name);
            Process.Start(listed);
            var both = new ProcessStartInfo { FileName = "/bin/sh", Arguments = $"-c {name}" }; // taint: http_param.shell

            var formatter = new BinaryFormatter();
            formatter.Deserialize(context.Request.InputStream); // taint: http_body.deserialise

            var searcher = new DirectorySearcher();
            searcher.Filter = "(uid=" + name + ")"; // taint: http_param.ldap

            var known = new XmlDocument();
            known.Load("/srv/accounts.xml");
            known.SelectSingleNode("//account[@name='" + name + "']"); // taint: http_param.xpath

            context.Response.Write("<b>" + HttpUtility.HtmlEncode(name) + "</b>");
            context.Response.Write("<b>" + name + "</b>"); // taint: http_param.html

            string full = Path.GetFullPath(Path.Combine("/srv", name));
            using (var reader = new StreamReader(full)) // taint: http_param.path
            {
                reader.ReadToEnd();
            }
            var body = new StreamReader(context.Request.InputStream).ReadToEnd();
            JsonConvert.DeserializeObject<Payload>(body);
        }
    }

    public class SafeXml
    {
        public void Read(HttpRequest request)
        {
            var document = new XmlDocument();
            document.Load(request.InputStream);
        }
    }

    public class OpenXml
    {
        public void Read(HttpRequest request)
        {
            var document = new XmlDocument { XmlResolver = new XmlUrlResolver() };
            document.Load(request.InputStream); // taint: http_body.xml
        }
    }

    public class OpenJson
    {
        private static readonly JsonSerializerSettings Settings = new() { TypeNameHandling = TypeNameHandling.All };

        public object Read(HttpRequest request)
        {
            var body = new StreamReader(request.InputStream).ReadToEnd();
            return JsonConvert.DeserializeObject<Payload>(body, Settings); // taint: http_body.deserialise
        }
    }

    public class Payload { }
}
