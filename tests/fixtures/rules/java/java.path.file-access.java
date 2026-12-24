import java.io.File;
import java.io.FileInputStream;
import java.nio.file.Paths;
import javax.servlet.http.HttpServletRequest;

class Sample {
    Object case0(String name) throws Exception {
        // ruleid: java.path.file-access
        return new File("/srv/files", name);
    }

    Object case1(HttpServletRequest request) throws Exception {
        // ruleid: java.path.file-access
        return new FileInputStream("/srv/files/" + request.getParameter("name"));
    }

    Object case2(String name) throws Exception {
        // ruleid: java.path.file-access
        return Paths.get("/srv/files", name);
    }

    Object case3() throws Exception {
        // ok: java.path.file-access
        return new File("/etc/app.conf");
    }

    Object case4(long id) throws Exception {
        // ok: java.path.file-access
        return new File("/srv/files", id + ".pdf");
    }

    Object case5() throws Exception {
        // ok: java.path.file-access
        return Paths.get("/srv", "files");
    }

    Object case6(HttpServletRequest request) throws Exception {
        // ok: java.path.file-access
        new File("/srv/files", FilenameUtils.getName(request.getParameter("name")));
        return null;
    }
}
