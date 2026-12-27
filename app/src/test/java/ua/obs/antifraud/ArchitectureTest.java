package ua.obs.antifraud;

import static org.assertj.core.api.Assertions.*;

import java.io.IOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.constantpool.ClassEntry;
import java.lang.classfile.constantpool.PoolEntry;
import java.lang.classfile.constantpool.Utf8Entry;
import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/** Dependencies point inwards: interfaces and infrastructure depend on application and domain, never the reverse. */
class ArchitectureTest {
    private static final String ROOT = "ua/obs/antifraud/";

    @Test void domainIsFreeOfFrameworksTransportPersistenceAndOuterLayers() throws Exception {
        assertThat(violations("domain", "org/springframework/", "io/grpc/", "com/google/protobuf/", "io/micrometer/", "java/sql/",
                "javax/sql/", ROOT + "api/", ROOT + "application/", ROOT + "infrastructure/", ROOT + "interfaces/")).isEmpty();
    }

    @Test void applicationKnowsNeitherTheWireContractNorTheDatabase() throws Exception {
        assertThat(violations("application", "io/grpc/", "com/google/protobuf/", "io/micrometer/", "java/sql/", "javax/sql/",
                "org/springframework/jdbc/", ROOT + "api/", ROOT + "infrastructure/", ROOT + "interfaces/")).isEmpty();
    }

    @Test void infrastructureNeverReachesIntoInboundAdapters() throws Exception {
        assertThat(violations("infrastructure", "io/grpc/", ROOT + "api/", ROOT + "interfaces/")).isEmpty();
    }

    private static List<String> violations(String layer, String... forbidden) throws IOException, URISyntaxException {
        var classes = Path.of(FraudApplication.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        var layerRoot = classes.resolve(ROOT + layer);
        assertThat(layerRoot).isDirectory();
        var found = new ArrayList<String>();
        try (var files = Files.walk(layerRoot)) {
            for (var file : files.filter(path -> path.toString().endsWith(".class")).toList()) {
                var references = new TreeSet<String>();
                for (PoolEntry entry : ClassFile.of().parse(file).constantPool()) {
                    if (entry instanceof ClassEntry type) references.add(type.asInternalName());
                    if (entry instanceof Utf8Entry text) references.add(text.stringValue());
                }
                for (var reference : references)
                    for (var prefix : forbidden)
                        if (reference.contains(prefix)) found.add(classes.relativize(file) + " -> " + reference);
            }
        }
        return found;
    }
}
