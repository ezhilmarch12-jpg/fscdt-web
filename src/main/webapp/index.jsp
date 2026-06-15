<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ page import="com.apollo.fscdt.service.SystemContext" %>
<%
    SystemContext ctx = SystemContext.get();
    String msg = request.getParameter("msg");
    String err = request.getParameter("err");
%>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"/>
    <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
    <title>FSCDT &middot; Secure Cloud Data Transfer</title>
    <link rel="stylesheet" href="<%= request.getContextPath() %>/css/style.css"/>
</head>
<body>
<div class="wrap">
    <header>
        <h1>FSCDT</h1>
        <p class="sub">Flexible &amp; Secure Continuous Data Transfer &mdash; CP-ABE + AES-256-GCM</p>
    </header>

    <% if (msg != null) { %><div class="flash ok"><%= msg %></div><% } %>
    <% if (err != null) { %><div class="flash bad"><%= err %></div><% } %>

    <div class="grid">
        <section class="card">
            <h2>Log in</h2>
            <form method="post" action="<%= request.getContextPath() %>/login">
                <label>Username <input name="username" required/></label>
                <label>Password <input name="password" type="password" required/></label>
                <button type="submit">Log in</button>
            </form>
        </section>

        <section class="card">
            <h2>Register</h2>
            <form method="post" action="<%= request.getContextPath() %>/register">
                <label>Username <input name="username" required/></label>
                <label>Email <input name="email" type="email"/></label>
                <label>Group <input name="group" value="group:hospitalA"/></label>
                <label>Password <input name="password" type="password" required/></label>
                <label>Role
                    <select name="role">
                        <option value="owner">Data Owner</option>
                        <option value="user">Data User</option>
                    </select>
                </label>
                <fieldset>
                    <legend>Attributes</legend>
                    <% for (String a : ctx.universe) { %>
                        <label class="chk"><input type="checkbox" name="attributes" value="<%= a %>"/> <%= a %></label>
                    <% } %>
                </fieldset>
                <button type="submit">Register</button>
            </form>
        </section>
    </div>

    <footer>
        <p>Default access policy: <code><%= ctx.defaultPolicy %></code></p>
        <p>Clouds: <% for (String c : ctx.clouds) { %><span class="pill"><%= c %></span><% } %></p>
    </footer>
</div>
</body>
</html>
