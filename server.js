import express from 'express';
import autenticar from './authMiddleware.js';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import pool from './db.js';

const app = express();

app.use(express.json());

app.get('/teste-conexao', async (req, res) => {
    try {
        const [rows] = await pool.query('SELECT 1 + 1 AS resultado');
        res.json({ mensagem: 'Conexão funcionando!', resultado: rows[0].resultado });
    } catch (error) {
        res.status(500).json({ erro: 'Falha na conexão', detalhe: error.message });
    }
});

app.post('/users', async (req, res) => {
    try {
        const { name, email, password } = req.body;
        const hashedPassword = await bcrypt.hash(password, 10);

        const [result] = await pool.query(
            'INSERT INTO users (name, email, password) VALUES (?, ?, ?)',
            [name, email, hashedPassword]
        );

        res.status(201).json({ 
            mensagem: 'Usuário cadastrado com sucesso!', 
            id: result.insertId 
        });
    } catch (error) {
        res.status(500).json({ erro: 'Erro ao cadastrar usuário', detalhe: error.message });
    }
});
app.post('/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        const [rows] = await pool.query('SELECT * FROM users WHERE email = ?', [email]);

        if (rows.length === 0) {
            return res.status(401).json({ erro: 'Email ou senha inválidos' });
        }

        const user = rows[0];
        const senhaCorreta = await bcrypt.compare(password, user.password);

        if (!senhaCorreta) {
            return res.status(401).json({ erro: 'Email ou senha inválidos' });
        }

        const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });

        res.json({ mensagem: 'Login realizado com sucesso!', token });
    } catch (error) {
        res.status(500).json({ erro: 'Erro no login', detalhe: error.message });
 }
});
app.post('/accounts', autenticar, async (req, res) => {
    const { name, type, balance } = req.body;

    try {
        const [result] = await pool.query(
            'INSERT INTO accounts (user_id, name, type, balance) VALUES (?, ?, ?, ?)',
            [req.userId, name, type, balance]
        );

        res.status(201).json({ 
            mensagem: 'Conta criada com sucesso!', 
            id: result.insertId 
        });
    } catch (error) {
        res.status(500).json({ erro: 'Erro ao criar conta', detalhe: error.message });
    }
});
app.get('/accounts', autenticar, async (req, res) => {
    try {
        const [rows] = await pool.query('SELECT * FROM accounts WHERE user_id = ?', [req.userId]);
        res.json(rows);
    } catch (error) {
        res.status(500).json({ erro: 'Erro ao buscar contas', detalhe: error.message });
    }
});
app.put('/accounts/:id', autenticar, async (req, res) => {
    const { id } = req.params;
    const { name, type, balance } = req.body;

     try {
        const [result] = await pool.query(
            'UPDATE accounts SET name = ?, type = ?, balance = ? WHERE id = ? AND user_id = ?',
            [name, type, balance, id, req.userId]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({ erro: 'Conta não encontrada ou não pertence a você' });
        }

        res.json({ mensagem: 'Conta atualizada com sucesso!' });
    } catch (error) {
        res.status(500).json({ erro: 'Erro ao atualizar conta', detalhe: error.message });
    }
});

app.delete('/accounts/:id', autenticar, async (req, res) => {
    const { id } = req.params;

    try {
        const [result] = await pool.query(
            'DELETE FROM accounts WHERE id = ? AND user_id = ?',
            [id, req.userId]
        );

        if (result.affectedRows === 0) {
            return res.status(404).json({ erro: 'Conta não encontrada ou não pertence a você' });
        }

        res.json({ mensagem: 'Conta deletada com sucesso!' });
    } catch (error) {
        res.status(500).json({ erro: 'Erro ao deletar conta', detalhe: error.message });
    }
});
app.post('/categories', autenticar, async (req, res) => {
    const { name, type } = req.body;

    try {
        const [result] = await pool.query(
            'INSERT INTO categories (name, type) VALUES (?, ?)',
            [name, type]
        );

        res.status(201).json({ 
            mensagem: 'Categoria criada com sucesso!', 
            id: result.insertId 
        });
    } catch (error) {
        res.status(500).json({ erro: 'Erro ao criar categoria', detalhe: error.message });
    }
});

app.get('/categories', autenticar, async (req, res) => {
    try {
        const [rows] = await pool.query('SELECT * FROM categories');
        res.json(rows);
    } catch (error) {
        res.status(500).json({ erro: 'Erro ao buscar categorias', detalhe: error.message });
    }
});
app.post('/transactions', autenticar, async (req, res) => {
    const { account_id, category_id, description, amount, date } = req.body;

    try {
        const [accountCheck] = await pool.query(
            'SELECT id FROM accounts WHERE id = ? AND user_id = ?',
            [account_id, req.userId]
        );

        if (accountCheck.length === 0) {
            return res.status(403).json({ erro: 'Você não tem permissão para lançar nessa conta' });
        }

        const [result] = await pool.query(
            'INSERT INTO transactions (account_id, category_id, description, amount, date) VALUES (?, ?, ?, ?, ?)',
            [account_id, category_id, description, amount, date]
        );

        res.status(201).json({ 
            mensagem: 'Transação criada com sucesso!', 
            id: result.insertId 
        });
    } catch (error) {
        res.status(500).json({ erro: 'Erro ao criar transação', detalhe: error.message });
    }
});
app.get('/transactions', autenticar, async (req, res) => {
    try {
        const [rows] = await pool.query(
            `SELECT t.id, t.description, t.amount, t.date, 
                    a.name AS account_name, 
                    c.name AS category_name, c.type AS category_type
             FROM transactions t
             JOIN accounts a ON t.account_id = a.id
             JOIN categories c ON t.category_id = c.id
             WHERE a.user_id = ?`,
            [req.userId]
        );
        res.json(rows);
    } catch (error) {
        res.status(500).json({ erro: 'Erro ao buscar transações', detalhe: error.message });
    }
});

app.listen(3000, () => {
    console.log("eqp ta online bb");
});