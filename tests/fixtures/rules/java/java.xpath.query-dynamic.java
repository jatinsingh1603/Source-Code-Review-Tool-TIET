import javax.xml.xpath.XPath;
import org.w3c.dom.Document;

class Sample {
    Object case0(XPath xpath, Document document, String name) throws Exception {
        // ruleid: java.xpath.query-dynamic
        return xpath.evaluate("//user[@name='" + name + "']", document);
    }

    Object case1(XPath xpath, Document document) throws Exception {
        // ok: java.xpath.query-dynamic
        return xpath.evaluate("//user[@name=$name]", document);
    }
}
