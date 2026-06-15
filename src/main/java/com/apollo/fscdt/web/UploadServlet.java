package com.apollo.fscdt.web;

import com.apollo.fscdt.service.SystemContext;

import javax.servlet.ServletException;
import javax.servlet.annotation.MultipartConfig;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import javax.servlet.http.Part;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

@WebServlet("/upload")
@MultipartConfig(maxFileSize = 50 * 1024 * 1024)
public class UploadServlet extends HttpServlet {

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        SystemContext ctx = SystemContext.get();
        HttpSession session = req.getSession(false);
        if (session == null || session.getAttribute("user") == null) {
            resp.sendRedirect(req.getContextPath() + "/index.jsp?err="
                    + RegisterServlet.enc("Please log in first"));
            return;
        }
        String user = (String) session.getAttribute("user");
        String pass = (String) session.getAttribute("pass");
        String cloud = param(req, "cloud", ctx.clouds.get(0));
        String mime = param(req, "mime", "document");
        String policy = param(req, "policy", ctx.defaultPolicy);

        try {
            Part filePart = req.getPart("file");
            String filename = submittedFileName(filePart);
            byte[] data = readAll(filePart.getInputStream());

            String objectId = ctx.dataOwner.encryptAndUpload(
                    user, pass, cloud, filename, mime, data, policy);
            resp.sendRedirect(req.getContextPath() + "/dashboard.jsp?msg="
                    + RegisterServlet.enc("Encrypted + uploaded '" + filename
                    + "' to " + cloud + " (id " + objectId.substring(0, 8) + "...)"));
        } catch (Exception e) {
            resp.sendRedirect(req.getContextPath() + "/dashboard.jsp?err="
                    + RegisterServlet.enc(e.getMessage()));
        }
    }

    private static String param(HttpServletRequest r, String k, String def) {
        String v = r.getParameter(k);
        return (v == null || v.trim().isEmpty()) ? def : v.trim();
    }

    private static String submittedFileName(Part part) {
        String cd = part.getHeader("content-disposition");
        if (cd != null) {
            for (String token : cd.split(";")) {
                if (token.trim().startsWith("filename")) {
                    return token.substring(token.indexOf('=') + 1)
                            .trim().replace("\"", "");
                }
            }
        }
        return "upload.bin";
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) != -1) {
            bos.write(buf, 0, n);
        }
        return bos.toByteArray();
    }
}
