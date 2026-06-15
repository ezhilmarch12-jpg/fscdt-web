package com.apollo.fscdt.web;

import com.apollo.fscdt.service.AttackerService;
import com.apollo.fscdt.service.SystemContext;

import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Arrays;

/**
 * Runs the attacker harness against a stored object and reports whether each
 * attack surface recovered any plaintext (all should fail).
 */
@WebServlet("/attack")
public class AttackServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        SystemContext ctx = SystemContext.get();
        String cloud = req.getParameter("cloud");
        String objectId = req.getParameter("id");
        try {
            AttackerService atk = ctx.attacker;
            AttackerService.AttackResult r1 = atk.readStorage(cloud, objectId, null);
            AttackerService.AttackResult r3 = atk.forgeDecrypt(cloud, objectId,
                    Arrays.asList("role:nurse", "group:hospitalA")); // unauthorised set
            StringBuilder sb = new StringBuilder();
            sb.append("[1] ").append(r1.name).append(": ")
              .append(r1.succeeded ? "BREACH" : "BLOCKED").append(" - ").append(r1.detail);
            sb.append("  ||  [2] ").append(r3.name).append(": ")
              .append(r3.succeeded ? "BREACH" : "BLOCKED").append(" - ").append(r3.detail);
            resp.sendRedirect(req.getContextPath() + "/dashboard.jsp?msg="
                    + RegisterServlet.enc(sb.toString()));
        } catch (Exception e) {
            resp.sendRedirect(req.getContextPath() + "/dashboard.jsp?err="
                    + RegisterServlet.enc(e.getMessage()));
        }
    }
}
