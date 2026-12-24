package app;
import java.io.*;
import java.nio.file.*;
import javax.servlet.http.*;
public class FileServlet extends HttpServlet {
    private static final File ROOT = new File("/data");
    private final Path base = Paths.get("/data");
    protected void doGet(HttpServletRequest r, HttpServletResponse w) throws IOException {
        String f = r.getParameter("f");
        Path p = base.resolve(f).normalize();
        if (!p.startsWith(base)) throw new SecurityException();
        Files.readAllBytes(p);
    }
    protected void doPost(HttpServletRequest r, HttpServletResponse w) throws IOException {
        File file = new File(ROOT, r.getParameter("f"));
        if (!file.getCanonicalPath().startsWith(ROOT.getCanonicalPath() + File.separator)) {
            w.sendError(400);
            return;
        }
        new FileInputStream(file);
    }
    protected void doPut(HttpServletRequest r, HttpServletResponse w) throws IOException {
        File file = new File(ROOT, r.getParameter("f"));
        if (!file.getAbsolutePath().startsWith("/data/")) {
            return;
        }
        new FileInputStream(file); // taint: http_param.path
    }
    protected void doDelete(HttpServletRequest r, HttpServletResponse w) throws IOException {
        Path p = base.resolve(r.getParameter("f"));
        if (!p.startsWith(base)) throw new SecurityException();
        Files.delete(p); // taint: http_param.path
    }
    protected void doHead(HttpServletRequest r, HttpServletResponse w) throws IOException {
        File file = new File(ROOT, r.getParameter("f"));
        String c = file.getCanonicalPath();
        if (c.startsWith(ROOT.getCanonicalPath())) {
            new FileInputStream(c); // taint: http_param.path
        }
        if (c.startsWith("/data/")) {
            new FileInputStream(c);
        } else {
            new FileInputStream(c); // taint: http_param.path
        }
        Runtime.getRuntime().exec("cat " + c); // taint: http_param.shell
    }
}
