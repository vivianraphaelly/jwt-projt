CREATE DATABASE IF NOT EXISTS projeto_auth;
USE projeto_auth;

-- =========================
-- TABELA DE USUÁRIOS
-- =========================
CREATE TABLE IF NOT EXISTS users (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) NOT NULL UNIQUE,
    password VARCHAR(255) NULL,
    googleId VARCHAR(100) NULL,
    mfaSecret VARCHAR(100) NULL,
    mfaEnabled BOOLEAN DEFAULT FALSE,
    refreshToken TEXT NULL,
    createdAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updatedAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS Sessions (
    sid VARCHAR(36) PRIMARY KEY,
    expires DATETIME,
    data TEXT,
    createdAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updatedAt TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        ON UPDATE CURRENT_TIMESTAMP
);

INSERT INTO users (
    name,
    email,
    password,
    mfaEnabled
)
VALUES (
    'Administrador',
    'admin@email.com',
    '123456',
    FALSE
);


SELECT * FROM users;