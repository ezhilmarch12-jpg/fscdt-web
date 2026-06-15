package com.apollo.fscdt.web;

import com.apollo.fscdt.model.MigrationReceipt;
import com.apollo.fscdt.service.SystemContext;

import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;

@WebServlet("/migrate")
public class MigrateServlet extends HttpServlet {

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
        String objectId = req.getParameter("id");
        String source = req.getParameter("source");
        String dest = req.getParameter("dest");
        boolean keep = "on".equals(req.getParameter("keep"));
        try {
            MigrationReceipt r = ctx.dataOwner.migrate(objectId, source, dest, keep);
            String msg = "Migrated " + objectId.substring(0, 8) + "... from " + r.source
                    + " to " + r.destination + ": " + r.bytesMoved
                    + " ciphertext bytes copied verbatim, re-encrypted="
                    + r.reencrypted + ", plaintext exposed=" + r.plaintextExposed;
            resp.sendRedirect(req.getContextPath() + "/dashboard.jsp?msg="
                    + RegisterServlet.enc(msg));
        } catch (Exception e) {
            resp.sendRedirect(req.getContextPath() + "/dashboard.jsp?err="
                    + RegisterServlet.enc(e.getMessage()));
        }
    }
}
