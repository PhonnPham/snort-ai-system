<!DOCTYPE html>
<html>
<head>
    <title>Login - Victim Web</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f0f0f0; }
        .container { background: white; padding: 30px; border-radius: 8px; max-width: 400px; margin: 0 auto; }
        input { width: 100%; padding: 10px; margin: 10px 0; border: 1px solid #ddd; border-radius: 4px; }
        button { width: 100%; padding: 12px; background: #0066cc; color: white; border: none; border-radius: 4px; cursor: pointer; }
        button:hover { background: #0052a3; }
        .error { color: red; margin: 10px 0; }
    </style>
</head>
<body>
    <div class="container">
        <h2>🔐 Login</h2>
        <?php
        if ($_SERVER['REQUEST_METHOD'] === 'POST') {
            $username = $_POST['username'] ?? '';
            $password = $_POST['password'] ?? '';
            
            // Intentionally vulnerable - simple check
            if ($username === 'admin' && $password === 'admin123') {
                echo '<p style="color: green;">✓ Login successful!</p>';
            } else {
                echo '<p class="error">✗ Invalid credentials. Try admin/admin123</p>';
            }
            
            // Log attempt
            error_log("Login attempt: $username");
        }
        ?>
        <form method="POST">
            <input type="text" name="username" placeholder="Username" required>
            <input type="password" name="password" placeholder="Password" required>
            <button type="submit">Login</button>
        </form>
        <p><a href="/">← Back to Home</a></p>
    </div>
</body>
</html>
