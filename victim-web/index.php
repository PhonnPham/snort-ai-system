<!DOCTYPE html>
<html>
<head>
    <title>Victim Web Application</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f0f0f0; }
        .container { background: white; padding: 20px; border-radius: 8px; max-width: 600px; margin: 0 auto; }
        h1 { color: #333; }
        a { display: block; margin: 10px 0; color: #0066cc; text-decoration: none; }
        a:hover { text-decoration: underline; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🎯 Test Target Web Application</h1>
        <p>This is a deliberately vulnerable web application for security testing.</p>
        
        <h2>Available Endpoints:</h2>
        <ul>
            <li><a href="/login.php">Login Page</a> - For brute force testing</li>
            <li><a href="/admin.php">Admin Panel</a> - For web attack testing</li>
            <li><a href="/upload.php">File Upload</a> - For infiltration testing</li>
            <li><a href="/api.php?id=1">API Endpoint</a> - For SQL injection testing</li>
        </ul>
        
        <p><strong>Server Time:</strong> <?php echo date('Y-m-d H:i:s'); ?></p>
        <p><strong>Server IP:</strong> <?php echo $_SERVER['SERVER_ADDR']; ?></p>
    </div>
</body>
</html>
