<!DOCTYPE html>
<html>
<head>
    <title>File Upload - Victim Web</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f0f0f0; }
        .container { background: white; padding: 30px; border-radius: 8px; max-width: 500px; margin: 0 auto; }
        input[type="file"] { margin: 15px 0; }
        button { padding: 10px 20px; background: #0066cc; color: white; border: none; border-radius: 4px; cursor: pointer; }
        .success { color: green; margin: 15px 0; }
    </style>
</head>
<body>
    <div class="container">
        <h2>📁 File Upload</h2>
        
        <?php
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_FILES['file'])) {
            $file = $_FILES['file'];
            $filename = $file['name'];
            $size = $file['size'];
            
            // Intentionally vulnerable - no validation
            echo "<div class='success'>";
            echo "✓ File uploaded: $filename (" . round($size/1024, 2) . " KB)<br>";
            echo "File type: " . $file['type'];
            echo "</div>";
        }
        ?>
        
        <form method="POST" enctype="multipart/form-data">
            <p>Upload any file (no restrictions for testing):</p>
            <input type="file" name="file" required>
            <button type="submit">Upload</button>
        </form>
        
        <p style="margin-top: 30px;"><a href="/">← Back to Home</a></p>
    </div>
</body>
</html>
