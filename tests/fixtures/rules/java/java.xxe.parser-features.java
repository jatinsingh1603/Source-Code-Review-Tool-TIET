import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.stream.XMLInputFactory;

class Sample {
    Object case0(DocumentBuilderFactory factory) throws Exception {
        // ruleid: java.xxe.parser-features
        factory.setFeature("http://xml.org/sax/features/external-general-entities", true);
        return null;
    }

    Object case1(DocumentBuilderFactory factory) throws Exception {
        // ruleid: java.xxe.parser-features
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
        return null;
    }

    Object case2(XMLInputFactory factory) throws Exception {
        // ruleid: java.xxe.parser-features
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, true);
        return null;
    }

    Object case3(DocumentBuilderFactory factory) throws Exception {
        // ok: java.xxe.parser-features
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return null;
    }

    Object case4(XMLInputFactory factory) throws Exception {
        // ok: java.xxe.parser-features
        factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        return null;
    }
}
