import java.io.IOException;
import java.lang.module.ModuleDescriptor;
import java.lang.module.ModuleFinder;
import java.lang.module.ModuleReference;
import java.lang.reflect.Modifier;
import java.net.URI;
import java.nio.file.FileSystem;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/** Lists every public type of the packages this Java offers to programs: module, package, name. For surface.py --self-check. */
public final class ListTypes {
    private ListTypes() {
    }

    public static void main(String[] args) throws IOException {
        FileSystem jrt = FileSystems.getFileSystem(URI.create("jrt:/"));
        for (ModuleReference r : ModuleFinder.ofSystem().findAll()) {
            ModuleDescriptor d = r.descriptor();
            for (ModuleDescriptor.Exports e : d.exports()) {
                if (e.isQualified()) {
                    continue;
                }
                Path folder = jrt.getPath("modules", d.name(), e.source().replace('.', '/'));
                List<Path> all;
                try (Stream<Path> s = Files.list(folder)) {
                    all = s.filter(p -> p.toString().endsWith(".class")).collect(Collectors.toList());
                }
                for (Path p : all) {
                    String n = p.getFileName().toString();
                    n = n.substring(0, n.length() - 6);
                    if (n.equals("package-info") || n.matches(".*\\$\\d.*")) {
                        continue;
                    }
                    try {
                        Class<?> c = Class.forName(e.source() + "." + n, false, ClassLoader.getSystemClassLoader());
                        if (Modifier.isPublic(c.getModifiers()) && c.getEnclosingClass() == null) {
                            System.out.println(d.name() + " " + e.source() + " " + n);
                        }
                    } catch (ClassNotFoundException | LinkageError x) {
                        System.out.println(d.name() + " " + e.source() + " " + n);
                    }
                }
            }
        }
    }
}
