package com.example.export;

import jakarta.servlet.http.HttpServletRequest;
import java.io.FileReader;
import java.io.IOException;

interface Exporter {
    void export(String name) throws IOException;

    void export(String name, int copies) throws IOException;
}

class FileExporter implements Exporter {
    public void export(String name) throws IOException {
        new FileReader("/srv/" + name); // taint: http_param.path
    }

    public void export(String name, int copies) throws IOException {
        new FileReader("/srv/copies" + copies);
    }
}

class ShellExporter implements Exporter {
    public void export(String name) throws IOException {
        Runtime.getRuntime().exec("export " + name); // taint: http_param.shell
    }

    public void export(String name, int copies) throws IOException {
        Runtime.getRuntime().exec("export-copies " + copies);
    }
}

class ExportController {
    private Exporter exporter;

    void run(HttpServletRequest request) throws IOException {
        exporter.export(request.getParameter("name"));
        exporter.export(request.getParameter("name"), 2);
    }
}
