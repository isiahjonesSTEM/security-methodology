package plant.samples;

import javax.ejb.SessionBean;                                             // EXPECT JAVA-OLD-10
import javax.xml.bind.JAXBContext;                                        // EXPECT JAVA-OLD-04

abstract class OldParts implements SessionBean {
    private static final long serialVersionUID = 1;

    abstract JAXBContext context();
}
