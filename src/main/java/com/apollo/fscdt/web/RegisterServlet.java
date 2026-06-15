package com.apollo.fscdt.web;

import com.apollo.fscdt.service.SystemContext;

import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

@WebServlet("/register")
public class RegisterServlet extends HttpServlet {

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp)
            throws ServletException, IOException {
        SystemContext ctx = SystemContext.get();
        String username = req.getParameter("username");
        String email = req.getParameter("email");
        String group = req.getParameter("group");
        String password = req.getParameter("password");
        String role = req.getParameter("role");
        String[] attrs = req.getParameterValues("attributes");

        List<String> attributes = new ArrayList<String>();
        if (attrs != null) {
            for (String a : attrs) {
                if (a != null && !a.trim().isEmpty()) {
                    attributes.add(a.trim());
                }
            }
        }
        try {
            ctx.keyAuthority.register(username, email, group,
                    password, role == null ? "user" : role, attributes);
            resp.sendRedirect(req.getContextPath() + "/index.jsp?msg="
                    + enc("Registered " + username + ". You can now log in."));
        } catch (Exception e) {
            resp.sendRedirect(req.getContextPath() + "/index.jsp?err=" + enc(e.getMessage()));
        }
    }

    static String enc(String s) throws IOException {
        return java.net.URLEncoder.encode(s == null ? "" : s, "UTF-8");
    }
}
