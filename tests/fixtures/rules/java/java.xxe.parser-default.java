import java.io.InputStream;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;

class Sample {
    Object case0(InputStream input) throws Exception {
        // ruleid: java.xxe.parser-default
        return DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(input);
    }

    Object case1(InputStream input) throws Exception {
        // ruleid: java.xxe.parser-default
        return XMLInputFactory.newInstance().createXMLStreamReader(input);
    }

    Object case2(InputStream input) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        // ok: java.xxe.parser-default
        return factory.newDocumentBuilder().parse(input);
    }

    Object case3(InputStream input) throws Exception {
        XMLInputFactory factory = XMLInputFactory.newInstance();
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        // ok: java.xxe.parser-default
        return factory.createXMLStreamReader(input);
    }

    Object case4(java.io.InputStream in) throws Exception {
        // a later change may set disallow-doctype-decl
        // ruleid: java.xxe.parser-default
        DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in);
        return null;
    }
}
