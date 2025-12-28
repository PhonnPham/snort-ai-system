<!DOCTYPE html>
<html>
<head>
    <title>Admin Panel - Victim Web</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f0f0f0; }
        .container { background: white; padding: 30px; border-radius: 8px; max-width: 600px; margin: 0 auto; }
        .query-box { background: #f9f9f9; padding: 15px; margin: 15px 0; border-radius: 4px; border: 1px solid #ddd; }
    </style>
</head>
<body>
    <div class="container">
        <h2>⚙️ Admin Panel</h2>
        
        <?php
        // Intentionally vulnerable to SQL injection
        if (isset($_GET['id'])) {
            $id = $_GET['id'];
            echo "<div class='query-box'>";
            echo "<p><strong>Query:</strong> SELECT * FROM users WHERE id = $id</p>";
            echo "<p>User ID: $id - Fetching data...</p>";
            echo "</div>";
        }
        
        // XSS vulnerability
        if (isset($_GET['search'])) {
            $search = $_GET['search'];
            echo "<div class='query-box'>";
            echo "<p>Search results for: $search</p>";
            echo "</div>";
        }
        ?>
        
        <h3>Test SQL Injection:</h3>
        <p><a href="?id=1">Normal: ?id=1</a></p>
        <p><a href="?id=1' OR '1'='1">Attack: ?id=1' OR '1'='1</a></p>
        <p><a href="?id=1; DROP TABLE users">Attack: ?id=1; DROP TABLE users</a></p>
        
        <h3>Test XSS:</h3>
        <p><a href="?search=<script>alert('XSS')</script>">Attack: XSS payload</a></p>
        
        <p><a href="/">← Back to Home</a></p>
    </div>
</body>
</html>
