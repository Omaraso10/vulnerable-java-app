package com.example.vulnerableapp;

import java.io.*;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.net.UnknownHostException;
import java.sql.*;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.util.logging.Logger;
import org.owasp.esapi.ESAPI;
import org.owasp.esapi.errors.ValidationException;

public class VulnerableServlet extends HttpServlet {

    private static final Logger log = Logger.getLogger(VulnerableServlet.class.getName());
    private static final String DB_URL = "jdbc:hsqldb:mem:testdb";
    private static final String DB_USER = "SA";
    private static final String DB_PASSWORD = "";

    @Override
    public void init() throws ServletException {
        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD)) {
            conn.createStatement().execute("CREATE TABLE users (id INT, name VARCHAR(50));");
            conn.createStatement().execute("INSERT INTO users (id, name) VALUES (1, 'Alice');");
            conn.createStatement().execute("INSERT INTO users (id, name) VALUES (2, 'Bob');");
            conn.createStatement().execute("CREATE TABLE comments (comment VARCHAR(255));");
        } catch (SQLException e) {
            throw new ServletException("Error initializing database", e);
        }
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String action = req.getParameter("action");
        if (action == null) {
            resp.getWriter().println("Please specify an action.");
            return;
        }

        switch (action) {
            case "sql_injection":
                handleSqlInjection(req, resp);
                break;
            case "reflected_xss":
                handleReflectedXss(req, resp);
                break;
            case "stored_xss":
                handleStoredXssGet(req, resp);
                break;
            case "path_traversal":
                handlePathTraversal(req, resp);
                break;
            case "ssrf":
                handleSsrf(req, resp);
                break;
            case "log_forging":
                handleLogForging(req, resp);
                break;
            default:
                resp.getWriter().println("Unknown action.");
        }
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String action = req.getParameter("action");
        if ("stored_xss".equals(action)) {
            handleStoredXssPost(req, resp);
        } else {
            doGet(req, resp);
        }
    }

    private void handleSqlInjection(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String id = req.getParameter("id");
        PrintWriter out = resp.getWriter();
        out.println("<html><body>");
        out.println("<h1>SQL Injection</h1>");

        String sql = "SELECT name FROM users WHERE id = ?"; // Use PreparedStatement
        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
             PreparedStatement pstmt = conn.prepareStatement(sql)) {

            try {
                int userId = Integer.parseInt(id);
                pstmt.setInt(1, userId);
            } catch (NumberFormatException e) {
                out.println("<p>Error: Invalid ID format.</p>");
                out.println("</body></html>");
                return;
            }

            ResultSet rs = pstmt.executeQuery();

            out.println("<h2>Results for ID: " + ESAPI.encoder().encodeForHTML(id) + "</h2>");
            while (rs.next()) {
                out.println("<p>" + ESAPI.encoder().encodeForHTML(rs.getString("name")) + "</p>");
            }
        } catch (SQLException e) {
            out.println("<p>Error: " + e.getMessage() + "</p>");
        }
        out.println("</body></html>");
    }

    private void handleReflectedXss(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String name = req.getParameter("name");
        resp.setContentType("text/html");
        PrintWriter out = resp.getWriter();
        out.println("<html><body>");
        out.println("<h1>Reflected XSS</h1>");
        // Encode output to prevent XSS
        out.println("<p>Hello, " + ESAPI.encoder().encodeForHTML(name) + "</p>");
        out.println("</body></html>");
    }

    private void handleStoredXssGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        resp.setContentType("text/html");
        PrintWriter out = resp.getWriter();
        out.println("<html><body>");
        out.println("<h1>Stored XSS</h1>");
        out.println("<h2>Comments</h2>");

        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT comment FROM comments")) {
            
            while (rs.next()) {
                // Encode output from database to prevent Stored XSS
                out.println("<p>" + ESAPI.encoder().encodeForHTML(rs.getString("comment")) + "</p>");
            }
        } catch (SQLException e) {
            out.println("<p>Error: " + e.getMessage() + "</p>");
        }

        out.println("<h2>Add a comment</h2>");
        out.println("<form method=\"POST\" action=\"?action=stored_xss\">");
        out.println("<textarea name=\"comment\"></textarea>");
        out.println("<input type=\"submit\" value=\"Submit\">");
        out.println("</form>");
        out.println("</body></html>");
    }

    private void handleStoredXssPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String comment = req.getParameter("comment");
        String sql = "INSERT INTO comments (comment) VALUES (?)"; // Use PreparedStatement
        try (Connection conn = DriverManager.getConnection(DB_URL, DB_USER, DB_PASSWORD);
             PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setString(1, comment);
            pstmt.executeUpdate();
        } catch (SQLException e) {
            throw new IOException("Database error", e);
        }
        resp.sendRedirect("?action=stored_xss");
    }

    private void handlePathTraversal(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String filename = req.getParameter("filename");
        PrintWriter out = resp.getWriter();
        out.println("<html><body>");
        out.println("<h1>Path Traversal</h1>");

        if (filename == null || filename.isEmpty() || filename.contains("..")) {
            out.println("<p>Filename parameter is invalid or contains traversal characters.</p></body></html>");
            return;
        }

        String basePath = "C:\\temp\\";
        File baseDir = new File(basePath);
        File requestedFile = new File(baseDir, filename);

        // Security Check: Ensure the requested file's canonical path is within the base directory's canonical path
        if (!requestedFile.getCanonicalPath().startsWith(baseDir.getCanonicalPath())) {
            out.println("<p>Access denied: Path Traversal attempt detected.</p>");
        } else {
            try (BufferedReader reader = new BufferedReader(new FileReader(requestedFile))) {
                String line;
                out.println("<h2>Contents of " + ESAPI.encoder().encodeForHTML(filename) + "</h2>");
                out.println("<pre>");
                while ((line = reader.readLine()) != null) {
                    out.println(ESAPI.encoder().encodeForHTML(line));
                }
                out.println("</pre>");
            } catch (FileNotFoundException e) {
                out.println("<p>File not found: " + ESAPI.encoder().encodeForHTML(filename) + "</p>");
            } catch (IOException e) {
                out.println("<p>Error reading file: " + ESAPI.encoder().encodeForHTML(e.getMessage()) + "</p>");
            }
        }
        out.println("</body></html>");
    }

    private void handleSsrf(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String urlParam = req.getParameter("url");
        PrintWriter out = resp.getWriter();
        resp.setContentType("text/plain");
        out.println("<h1>SSRF</h1>");

        if (urlParam == null) {
            out.println("URL parameter is missing.");
            return;
        }

        try {
            // Validate URL format using ESAPI
            ESAPI.validator().getValidInput("URL", urlParam, "URL", 255, false);

            URL url = new URL(urlParam);

            // Security Check: Protocol validation
            String protocol = url.getProtocol().toLowerCase();
            if (!"http".equals(protocol) && !"https".equals(protocol)) {
                throw new SecurityException("Invalid protocol. Only HTTP and HTTPS are allowed.");
            }

            // Security Check: Prevent requests to internal/private IP addresses
            InetAddress address = InetAddress.getByName(url.getHost());
            if (address.isSiteLocalAddress() || address.isLoopbackAddress()) {
                throw new SecurityException("Access to internal resources is forbidden.");
            }

            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(5000); // Set timeouts to prevent DoS
            conn.setReadTimeout(5000);
            conn.setRequestMethod("GET");

            try (BufferedReader in = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                String inputLine;
                StringBuilder content = new StringBuilder();
                while ((inputLine = in.readLine()) != null) {
                    content.append(inputLine);
                }
                out.println("<h2>Content from " + ESAPI.encoder().encodeForHTML(urlParam) + "</h2>");
                out.println(content.toString());
            } 
        } catch (ValidationException | SecurityException | UnknownHostException e) {
            out.println("Security Error: " + ESAPI.encoder().encodeForHTML(e.getMessage()));
        } catch (Exception e) {
            out.println("Error fetching URL: " + ESAPI.encoder().encodeForHTML(e.getMessage()));
        }
    }

    private void handleLogForging(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String username = req.getParameter("username");
        PrintWriter out = resp.getWriter();
        out.println("<html><body>");
        out.println("<h1>Log Forging</h1>");
        
        if (username != null) {
            // Sanitize input by removing newline and tab characters to prevent log forging
            String sanitizedUsername = username.replaceAll("[\r\n\t]", "_");
            log.info("Attempting login for user: " + sanitizedUsername);
            out.println("<p>Logged attempt for username: " + ESAPI.encoder().encodeForHTML(username) + "</p>");
        } else {
             out.println("<p>Username parameter not provided.</p>");
        }

        out.println("<p>Check server logs for the sanitized entry.</p>");
        out.println("</body></html>");
    }
}
