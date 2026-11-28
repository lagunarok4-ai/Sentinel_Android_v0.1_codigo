package br.com.sentinel;

import static org.junit.Assert.*;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.junit.Test;

public class AuditTest {
    private Audit.Iocs parse(String pkg, String hash) throws Exception {
        String json = "{\"source\":\"Teste\",\"packages\":[" + pkg + "],\"apk_sha256\":[" + hash + "]}";
        return Audit.Iocs.parse(json.getBytes(StandardCharsets.UTF_8));
    }

    @Test public void matchesOnlyExactPackage() throws Exception {
        Audit.Iocs base = parse("\"org.example.app\"", "");
        assertTrue(base.packages.contains("org.example.app"));
        assertFalse(base.packages.contains("org.example.app2"));
    }

    @Test public void normalizesHash() throws Exception {
        String hash = "AB".repeat(32);
        assertTrue(parse("", "\"" + hash + "\"").hashes.contains("ab".repeat(32)));
    }

    @Test public void rejectsMalformedOrEmptyIndicators() {
        assertThrows(IOException.class, () -> parse("", ""));
        assertThrows(IOException.class, () -> parse("", "\"abcd\""));
        assertThrows(IOException.class, () -> parse("\"org.*\"", ""));
    }

    @Test public void rejectsExcessiveNestingBeforeParsing() {
        assertThrows(IOException.class, () -> parse("[".repeat(12000), ""));
    }

    @Test public void enforcesReadLimit() throws Exception {
        assertEquals(4, Audit.readLimited(new ByteArrayInputStream(new byte[4]), 4).length);
        assertThrows(IOException.class, () -> Audit.readLimited(new ByteArrayInputStream(new byte[5]), 4));
    }

    @Test public void separatesAlertsAndMatches() throws Exception {
        Audit.Result result = new Audit.Result();
        result.finding("REVISAR", "app", "permissão");
        result.finding("IOC", "app", "pacote");
        assertEquals(1, result.reviews);
        assertEquals(1, result.matches);
        assertEquals(2, result.findings.length());
    }
}
