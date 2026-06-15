<%@ page contentType="text/html;charset=UTF-8" language="java" %>
<%@ page import="com.apollo.fscdt.service.SystemContext" %>
<%@ page import="com.apollo.fscdt.model.StoredObjectRecord" %>
<%@ page import="java.util.List" %>
<%
    SystemContext ctx = SystemContext.get();
    String user = (session == null) ? null : (String) session.getAttribute("user");
    if (user == null) {
        response.sendRedirect(request.getContextPath() + "/index.jsp?err=Please+log+in");
        return;
    }
    String role = (String) session.getAttribute("role");
    String attrs = (String) session.getAttribute("attrs");
    String msg = request.getParameter("msg");
    String err = request.getParameter("err");
    String cp = request.getContextPath();
%>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"/>
    <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
    <title>FSCDT &middot; Dashboard</title>
    <link rel="stylesheet" href="<%= cp %>/css/style.css"/>
</head>
<body>
<div class="wrap">
    <header class="row">
        <div>
            <h1>FSCDT Dashboard</h1>
            <p class="sub"><b><%= user %></b> &middot; <%= role %> &middot; <span class="mono"><%= attrs %></span></p>
        </div>
        <a class="btn-link" href="<%= cp %>/logout">Log out</a>
    </header>

    <% if (msg != null) { %><div class="flash ok"><%= msg %></div><% } %>
    <% if (err != null) { %><div class="flash bad"><%= err %></div><% } %>

    <section class="card">
        <h2>Encrypt &amp; upload</h2>
        <form method="post" action="<%= cp %>/upload" enctype="multipart/form-data">
            <label>File <input type="file" name="file" required/></label>
            <div class="row">
                <label>Type
                    <select name="mime">
                        <option value="document">document</option>
                        <option value="photo">photo</option>
                        <option value="video">video</option>
                    </select>
                </label>
                <label>Cloud
                    <select name="cloud">
                        <% for (String c : ctx.clouds) { %><option value="<%= c %>"><%= c %></option><% } %>
                    </select>
                </label>
            </div>
            <label>Access policy
                <textarea name="policy" rows="2"><%= ctx.defaultPolicy %></textarea>
            </label>
            <button type="submit">Encrypt locally &amp; upload</button>
        </form>
    </section>

    <% for (String cloud : ctx.clouds) {
           List<StoredObjectRecord> objs = ctx.storage.list(cloud); %>
    <section class="card">
        <h2><%= cloud %> <span class="count"><%= objs.size() %></span></h2>
        <% if (objs.isEmpty()) { %>
            <p class="muted">No objects.</p>
        <% } else { %>
        <table>
            <tr><th>File</th><th>Type</th><th>Owner</th><th>Policy</th><th>Actions</th></tr>
            <% for (StoredObjectRecord o : objs) {
                   String other = ctx.clouds.get(0).equals(cloud) ? ctx.clouds.get(1) : ctx.clouds.get(0); %>
            <tr>
                <td><%= o.filename %></td>
                <td><%= o.mime %></td>
                <td><%= o.ownerId %></td>
                <td class="mono small"><%= o.policy %></td>
                <td class="actions">
                    <a class="btn small" href="<%= cp %>/download?cloud=<%= cloud %>&id=<%= o.objectId %>&name=<%= o.filename %>">Decrypt</a>
                    <form method="post" action="<%= cp %>/migrate" class="inline">
                        <input type="hidden" name="id" value="<%= o.objectId %>"/>
                        <input type="hidden" name="source" value="<%= cloud %>"/>
                        <input type="hidden" name="dest" value="<%= other %>"/>
                        <button class="small" type="submit">Migrate &rarr; <%= other %></button>
                    </form>
                    <a class="btn small danger" href="<%= cp %>/attack?cloud=<%= cloud %>&id=<%= o.objectId %>">Attack</a>
                </td>
            </tr>
            <% } %>
        </table>
        <% } %>
    </section>
    <% } %>

    <footer>
        <p class="muted">Decrypt succeeds only if your attributes satisfy the object policy. Migration copies ciphertext verbatim between clouds &mdash; no decryption, no key exposure.</p>
    </footer>
</div>
</body>
</html>
