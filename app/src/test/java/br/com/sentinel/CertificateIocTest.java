package br.com.sentinel;

import static org.junit.Assert.*;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.junit.Test;

public class CertificateIocTest {
    private static final String HASH = "3ac97735164824657b683e805133b1274b2dedabf9fdd6aa9aca31089d501e64";
    private Audit.Iocs parse(String certificates) throws Exception {
        String json = "{\"source\":\"Teste\",\"packages\":[],\"apk_sha256\":[],\"cert_sha256\":" + certificates + "}";
        return Audit.Iocs.parse(json.getBytes(StandardCharsets.UTF_8));
    }
    @Test public void certificateOnlyBaseKeepsApkHashesSeparate() throws Exception {
        Audit.Iocs base = parse("[\"" + HASH.toUpperCase(Locale.ROOT) + "\"]");
        assertTrue(base.certificates.contains(HASH));
        assertTrue(base.hashes.isEmpty());
    }
    @Test(expected = IOException.class) public void rejectsTruncatedCertificate() throws Exception {
        parse("[\"1234\"]");
    }
}
