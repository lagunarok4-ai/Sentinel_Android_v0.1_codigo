package br.com.sentinel;

import java.io.IOException;
import org.junit.Test;
import static org.junit.Assert.*;

public class NetworkReviewTest {
    private String row(String host,int port,String proto) {
        return "6,10.0.0.1,12345,192.0.2.4,"+port+",10100,App,org.example.app,"+proto+",Closed,"+host+",100,20,1,1,0,1";
    }

    @Test public void comparesNamesPortsAndPreservesUnknowns() throws Exception {
        String csv=NetworkReview.HEADER+"\n"+row("MTALK.GOOGLE.COM.",5228,"TLS")+"\n"+
                row("mtalk.google.com",80,"HTTP")+"\n"+row("mtalk.google.com.example.net",443,"TLS")+"\n"+
                row("mtalk.google.com",53,"DNS")+"\n"+row("",443,"TLS")+"\n"+"bad,line";
        NetworkReview review=NetworkReview.parse(csv);
        assertEquals(5,review.rows);
        assertEquals(1,review.skipped);
        for(NetworkReview.Kind kind:NetworkReview.Kind.values()) assertEquals(kind==NetworkReview.Kind.IP?2:1,review.groups.get(kind).size());
        assertTrue(review.format(12).contains("org.example.app"));
    }

    @Test public void rejectsForeignCsvAndEmptyCapture() {
        assertThrows(IOException.class,()->NetworkReview.parse("name,ip\nfoo,bar"));
        assertThrows(IOException.class,()->NetworkReview.parse(NetworkReview.HEADER));
    }

    @Test public void readsQuotedFieldsWithoutShiftingColumns() throws Exception {
        String record = row("mtalk.google.com",5228,"TLS")
                .replace(",App,", ",\"App, \"\"edição\"\"\r\nmóvel\",");
        NetworkReview review = NetworkReview.parse(NetworkReview.HEADER+"\n"+record);
        assertEquals(1,review.rows);
        assertEquals(0,review.skipped);
        assertEquals(1,review.groups.get(NetworkReview.Kind.MATCH).size());
        assertTrue(review.format(12).contains("titularidade do IP não verificada"));
    }

    @Test public void aggregatesRepeatedObservations() throws Exception {
        String line=row("chromiumdash.appspot.com",443,"TLS")+",";
        NetworkReview r=NetworkReview.parse("\ufeff"+NetworkReview.HEADER+",Malicious\r\n"+line+"\r\n"+line);
        assertTrue(r.format(12).contains("(2×)"));
    }
}
