import java.io.InputStream;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;

public class CatalogImporter {

    private final ProductRepository repo;

    public CatalogImporter(ProductRepository repo) {
        this.repo = repo;
    }

    public int importFeed(InputStream supplierFeed) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        Document doc = builder.parse(supplierFeed);

        NodeList items = doc.getElementsByTagName("product");
        for (int i = 0; i < items.getLength(); i++) {
            Element e = (Element) items.item(i);
            repo.upsert(
                e.getAttribute("sku"),
                e.getElementsByTagName("name").item(0).getTextContent(),
                e.getElementsByTagName("description").item(0).getTextContent());
        }
        return items.getLength();
    }
}
