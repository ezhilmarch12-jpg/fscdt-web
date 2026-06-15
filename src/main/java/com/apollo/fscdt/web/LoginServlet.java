package com.apollo.fscdt.web;

import com.apollo.fscdt.model.Account;
import com.apollo.fscdt.service.SystemContext;

import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.io.IOException;

@WebServlet("/login")
public class LoginServlet extends HttpServlet {

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        SystemContext ctx = SystemContext.get();
        String username = req.getParameter("username");
        String password = req.getParameter("password");
        try {
            if (!ctx.keyAuthority.login(username, password)) {
                resp.sendRedirect(req.getContextPath()
                        + "/index.jsp?err=" + RegisterServlet.enc("Invalid credentials"));
                return;
            }
            // The Key Authority issues a CP-ABE secret key bound to the user's attributes.
            byte[] sk = ctx.keyAuthority.issueSecretKey(username, password);
            Account a = ctx.keyAuthority.account(username);

            HttpSession session = req.getSession(true);
            session.setAttribute("user", username);
            session.setAttribute("pass", password);  // demo: enables owner re-encryption on upload
            session.setAttribute("role", a.role);
            session.setAttribute("attrs", String.join(", ", a.attributes));
            session.setAttribute("sk", sk);
            resp.sendRedirect(req.getContextPath() + "/dashboard.jsp");
        } catch (Exception e) {
            resp.sendRedirect(req.getContextPath()
                    + "/index.jsp?err=" + RegisterServlet.enc(e.getMessage()));
        }
    }
}
