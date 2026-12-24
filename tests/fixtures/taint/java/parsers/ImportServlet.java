package com.example.imports;

import java.io.IOException;
import java.io.StringReader;
import java.util.Map;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;
import org.apache.commons.io.FileUtils;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

public class ImportServlet extends HttpServlet {
    private boolean strict;

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String text = req.getParameter("text");
        Yaml open = new Yaml();
        open.load(text); // taint: http_param.deserialise
        Yaml safe = new Yaml(new SafeConstructor(new LoaderOptions()));
        safe.load(text);
        new Yaml(new SafeConstructor(new LoaderOptions())).load(text);
        FileUtils.deleteQuietly(new java.io.File("/srv/imports", req.getParameter("old"))); // taint: http_param.path
    }

    Document open(HttpServletRequest req) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(new InputSource(new StringReader(req.getParameter("xml")))); // taint: http_param.xml
    }

    Document closed(HttpServletRequest req) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return factory.newDocumentBuilder().parse(new InputSource(new StringReader(req.getParameter("xml"))));
    }

    void sometimes(HttpServletRequest req) throws Exception {
        XMLInputFactory factory = XMLInputFactory.newInstance();
        if (strict) {
            factory.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        }
        factory.createXMLStreamReader(new StringReader(req.getParameter("xml"))); // taint: http_param.xml
        XMLInputFactory other = XMLInputFactory.newInstance();
        other.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        other.createXMLStreamReader(new StringReader(req.getParameter("xml")));
    }

    String unrelated(HttpServletRequest req, Reader reader) {
        return reader.parse(req.getParameter("token"));
    }
}
