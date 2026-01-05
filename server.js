const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key-123';

app.use(cors());
app.use(express.json());
app.use(express.static('public'));

// База данных SQLite (проще чем MongoDB)
const db = new sqlite3.Database(':memory:'); // В памяти - для Railway

// Инициализация базы данных
db.serialize(() => {
    // Таблица пользователей
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        login TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        name TEXT NOT NULL,
        role TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Таблица записей
    db.run(`CREATE TABLE IF NOT EXISTS records (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        client_name TEXT NOT NULL,
        client_phone TEXT NOT NULL,
        service TEXT NOT NULL,
        master TEXT NOT NULL,
        master_login TEXT NOT NULL,
        time DATETIME NOT NULL,
        additional_info TEXT,
        status TEXT DEFAULT 'confirmed',
        created_by TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        updated_at DATETIME,
        updated_by TEXT
    )`);

    // Создаем админа по умолчанию
    const defaultUsers = [
        { login: 'admin', password: 'admin123', name: 'Администратор', role: 'admin' },
        { login: 'nadya', password: 'nadya123', name: 'Надя', role: 'master' },
        { login: 'edvard', password: 'edvard123', name: 'Эдвард', role: 'master' },
        { login: 'aika', password: 'aika123', name: 'Айка', role: 'master' },
        { login: 'sveta', password: 'sveta123', name: 'Света', role: 'master' },
        { login: 'anet', password: 'anet123', name: 'Анет', role: 'master' },
        { login: 'olya', password: 'olya123', name: 'Оля', role: 'master' },
        { login: 'goar', password: 'goar123', name: 'Гоар', role: 'master' }
    ];

    defaultUsers.forEach(user => {
        db.get('SELECT * FROM users WHERE login = ?', [user.login], (err, row) => {
            if (!row) {
                const hashedPassword = bcrypt.hashSync(user.password, 8);
                db.run(
                    'INSERT INTO users (login, password, name, role) VALUES (?, ?, ?, ?)',
                    [user.login, hashedPassword, user.name, user.role]
                );
            }
        });
    });
});

// Middleware для проверки токена
const authMiddleware = (req, res, next) => {
    const token = req.headers.authorization?.replace('Bearer ', '');

    if (!token) {
        return res.status(401).json({ error: 'Требуется авторизация' });
    }

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        req.user = decoded;
        next();
    } catch (error) {
        res.status(401).json({ error: 'Неверный токен' });
    }
};

// ========== РОУТЫ ==========

// Главная страница
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// 1. Авторизация
app.post('/api/auth/login', (req, res) => {
    const { login, password } = req.body;

    db.get('SELECT * FROM users WHERE login = ?', [login], (err, user) => {
        if (!user || !bcrypt.compareSync(password, user.password)) {
            return res.status(401).json({ error: 'Неверный логин или пароль' });
        }

        const token = jwt.sign(
            { id: user.id, login: user.login, name: user.name, role: user.role },
            JWT_SECRET,
            { expiresIn: '30d' }
        );

        res.json({
            token,
            user: {
                login: user.login,
                name: user.name,
                role: user.role
            }
        });
    });
});

// 2. Получить всех мастеров
app.get('/api/masters', authMiddleware, (req, res) => {
    db.all('SELECT name, login FROM users WHERE role = "master" ORDER BY name', [], (err, masters) => {
        if (err) return res.status(500).json({ error: 'Ошибка сервера' });
        res.json(masters);
    });
});

// 3. Добавить мастера (только админ)
app.post('/api/masters', authMiddleware, (req, res) => {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Доступ запрещен' });
    }

    const { name, login, password } = req.body;

    db.get('SELECT * FROM users WHERE login = ?', [login], (err, existing) => {
        if (existing) return res.status(400).json({ error: 'Логин уже существует' });

        const hashedPassword = bcrypt.hashSync(password, 8);
        db.run(
            'INSERT INTO users (login, password, name, role) VALUES (?, ?, ?, "master")',
            [login, hashedPassword, name],
            function(err) {
                if (err) return res.status(500).json({ error: 'Ошибка сервера' });
                res.json({ success: true, id: this.lastID });
            }
        );
    });
});

// 4. Получить записи
app.get('/api/records', authMiddleware, (req, res) => {
    let query = 'SELECT * FROM records';
    const params = [];

    if (req.user.role === 'master') {
        query += ' WHERE master_login = ?';
        params.push(req.user.login);
    }

    query += ' ORDER BY time DESC';

    db.all(query, params, (err, records) => {
        if (err) return res.status(500).json({ error: 'Ошибка сервера' });
        res.json(records);
    });
});

// 5. Создать запись (только админ)
app.post('/api/records', authMiddleware, (req, res) => {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Доступ запрещен' });
    }

    const {
        clientName, clientPhone, service, master, masterLogin,
        time, additionalInfo, status = 'confirmed'
    } = req.body;

    db.run(
        `INSERT INTO records
        (client_name, client_phone, service, master, master_login,
         time, additional_info, status, created_by)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [clientName, clientPhone, service, master, masterLogin,
         time, additionalInfo, status, req.user.login],
        function(err) {
            if (err) return res.status(500).json({ error: 'Ошибка сервера' });

            db.get('SELECT * FROM records WHERE id = ?', [this.lastID], (err, record) => {
                res.status(201).json(record);
            });
        }
    );
});

// 6. Обновить запись (только админ)
app.put('/api/records/:id', authMiddleware, (req, res) => {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Доступ запрещен' });
    }

    const { id } = req.params;
    const {
        clientName, clientPhone, service, master, masterLogin,
        time, additionalInfo, status
    } = req.body;

    db.run(
        `UPDATE records SET
         client_name = ?, client_phone = ?, service = ?, master = ?, master_login = ?,
         time = ?, additional_info = ?, status = ?, updated_at = CURRENT_TIMESTAMP, updated_by = ?
         WHERE id = ?`,
        [clientName, clientPhone, service, master, masterLogin,
         time, additionalInfo, status, req.user.login, id],
        function(err) {
            if (err) return res.status(500).json({ error: 'Ошибка сервера' });

            db.get('SELECT * FROM records WHERE id = ?', [id], (err, record) => {
                res.json(record);
            });
        }
    );
});

// 7. Удалить запись (только админ)
app.delete('/api/records/:id', authMiddleware, (req, res) => {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Доступ запрещен' });
    }

    const { id } = req.params;

    db.run('DELETE FROM records WHERE id = ?', [id], function(err) {
        if (err) return res.status(500).json({ error: 'Ошибка сервера' });
        res.json({ success: true });
    });
});

// 8. Удалить все записи (только админ)
app.delete('/api/records', authMiddleware, (req, res) => {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ error: 'Доступ запрещен' });
    }

    db.run('DELETE FROM records', function(err) {
        if (err) return res.status(500).json({ error: 'Ошибка сервера' });
        res.json({ success: true, deleted: this.changes });
    });
});

// 9. Получить записи по дате
app.get('/api/records/date/:date', authMiddleware, (req, res) => {
    const { date } = req.params;
    const startDate = `${date} 00:00:00`;
    const endDate = `${date} 23:59:59`;

    let query = `SELECT * FROM records WHERE time BETWEEN ? AND ?`;
    const params = [startDate, endDate];

    if (req.user.role === 'master') {
        query += ' AND master_login = ?';
        params.push(req.user.login);
    }

    query += ' ORDER BY time';

    db.all(query, params, (err, records) => {
        if (err) return res.status(500).json({ error: 'Ошибка сервера' });
        res.json(records);
    });
});

// Запуск сервера
app.listen(PORT, () => {
    console.log(`✅ Сервер запущен на порту ${PORT}`);
    console.log(`👉 Открой: http://localhost:${PORT}`);
});
