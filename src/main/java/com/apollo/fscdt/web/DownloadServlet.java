package com.apollo.fscdt.web;

import com.apollo.fscdt.service.AccessDenied;
import com.apollo.fscdt.service.SystemContext;

import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;

@WebServlet("/download")
public class DownloadServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        SystemContext ctx = SystemContext.get();
        HttpSession session = req.getSession(false);
        if (session == null || session.getAttribute("sk") == null) {
            resp.sendRedirect(req.getContextPath() + "/index.jsp?err="
                    + RegisterServlet.enc("Please log in first"));
            return;
        }
        byte[] sk = (byte[]) session.getAttribute("sk");
        String cloud = req.getParameter("cloud");
        String objectId = req.getParameter("id");
        String filename = req.getParameter("name");

        try {
            byte[] plaintext = ctx.dataUser.access(sk, cloud, objectId);
            resp.setContentType("application/octet-stream");
            resp.setHeader("Content-Disposition",
                    "attachment; filename=\"" + (filename == null ? "object" : filename) + "\"");
            resp.setContentLength(plaintext.length);
            resp.getOutputStream().write(plaintext);
            resp.getOutputStream().flush();
        } catch (AccessDenied ad) {
            resp.sendRedirect(req.getContextPath() + "/dashboard.jsp?err="
                    + RegisterServlet.enc("ACCESS DENIED: " + ad.getMessage()));
        } catch (Exception e) {
            resp.sendRedirect(req.getContextPath() + "/dashboard.jsp?err="
                    + RegisterServlet.enc(e.getMessage()));
        }
    }
}
