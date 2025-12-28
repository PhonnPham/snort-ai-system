FROM php:7.4-apache

# Install vulnerable web application
RUN apt-get update && apt-get install -y \
    wget \
    unzip \
    && rm -rf /var/lib/apt/lists/*

# Enable Apache modules
RUN a2enmod rewrite

# Create simple vulnerable PHP app
RUN mkdir -p /var/www/html
COPY index.php /var/www/html/
COPY login.php /var/www/html/
COPY admin.php /var/www/html/
COPY upload.php /var/www/html/

# Set permissions
RUN chown -R www-data:www-data /var/www/html && \
    chmod -R 755 /var/www/html

EXPOSE 80

CMD ["apache2-foreground"]
