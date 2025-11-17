const express = require('express');
const router = express.Router();
const pool = require('../database/db');
const bcrypt = require('bcrypt');
const { v4: uuidv4 } = require('uuid');
const { requireAuth } = require('../middleware/auth');

router.post('/register', async (req, res) => {
    const { email, password, nom, prenom } = req.body;

    if (!email || !password) {
        return res.status(400).json({ error: 'Email et mot de passe requis' });
    }

    const client = await pool.connect();
    try {
        await client.query('BEGIN');

        const checkUser = await client.query(
            'SELECT id FROM utilisateurs WHERE email = $1',
            [email]
        );

        if (checkUser.rows.length > 0) {
            return res.status(400).json({ error: 'Email déjà utilisé' });
        }

        const passwordHash = await bcrypt.hash(password, 10);

        const result = await client.query(
            `INSERT INTO utilisateurs (email, password_hash, nom, prenom)
             VALUES ($1, $2, $3, $4)
             RETURNING id, email, nom, prenom, date_creation`,
            [email, passwordHash, nom || null, prenom || null]
        );

        const newUser = result.rows[0];

        await client.query(
            `INSERT INTO utilisateur_roles (utilisateur_id, role_id)
             VALUES ($1, (SELECT id FROM roles WHERE nom = 'user'))`,
            [newUser.id]
        );

        await client.query('COMMIT');

        res.status(201).json({
            message: 'Utilisateur créé avec succès',
            user: newUser
        });

    } catch (error) {
        await client.query('ROLLBACK');
        console.error('Erreur création utilisateur:', error);
        res.status(500).json({ error: 'Erreur serveur' });
    } finally {
        client.release();
    }
});

router.post('/login', async (req, res) => {
    const { email, password } = req.body;
    const client = await pool.connect();

    try {
        await client.query('BEGIN');

        const userResult = await client.query(
            `SELECT id, email, password_hash, nom, prenom, actif 
             FROM utilisateurs 
             WHERE email = $1`,
            [email]
        );

        if (userResult.rows.length === 0) {
            await client.query(
                `INSERT INTO logs_connexion 
                (email_tentative, succes, message, adresse_ip, user_agent)
                VALUES ($1, FALSE, 'Utilisateur introuvable', $2, $3)`,
                [email, req.ip, req.headers['user-agent']]
            );

            await client.query('COMMIT');
            return res.status(401).json({ error: 'Email ou mot de passe incorrect' });
        }

        const user = userResult.rows[0];

        if (!user.actif) {
            await client.query(
                `INSERT INTO logs_connexion 
                (utilisateur_id, email_tentative, succes, message, adresse_ip, user_agent)
                VALUES ($1, $2, FALSE, 'Utilisateur désactivé', $3, $4)`,
                [user.id, email, req.ip, req.headers['user-agent']]
            );

            await client.query('COMMIT');
            return res.status(403).json({ error: 'Compte désactivé' });
        }

        const passwordMatch = await bcrypt.compare(password, user.password_hash);

        if (!passwordMatch) {
            await client.query(
                `INSERT INTO logs_connexion 
                (utilisateur_id, email_tentative, succes, message, adresse_ip, user_agent)
                VALUES ($1, $2, FALSE, 'Mot de passe incorrect', $3, $4)`,
                [user.id, email, req.ip, req.headers['user-agent']]
            );

            await client.query('COMMIT');
            return res.status(401).json({ error: 'Email ou mot de passe incorrect' });
        }

        const token = uuidv4();
        const expiresAt = new Date();
        expiresAt.setHours(expiresAt.getHours() + 24);

        await client.query(
            `INSERT INTO sessions (utilisateur_id, token, date_expiration)
             VALUES ($1, $2, $3)`,
            [user.id, token, expiresAt]
        );

        await client.query(
            `INSERT INTO logs_connexion 
            (utilisateur_id, email_tentative, succes, message, adresse_ip, user_agent)
            VALUES ($1, $2, TRUE, 'Connexion réussie', $3, $4)`,
            [user.id, email, req.ip, req.headers['user-agent']]
        );

        await client.query('COMMIT');

        res.json({
            message: 'Connexion réussie',
            token: token,
            expiresAt: expiresAt,
            user: {
                id: user.id,
                email: user.email,
                nom: user.nom,
                prenom: user.prenom
            }
        });

    } catch (error) {
        await client.query('ROLLBACK');
        console.error('Erreur login:', error);
        res.status(500).json({ error: 'Erreur serveur' });
    } finally {
        client.release();
    }
});

// GET /api/auth/profile
router.get('/profile', requireAuth, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT
                u.id,
                u.email,
                u.nom,
                u.prenom,
                u.date_creation,
                ARRAY_AGG(r.nom) AS roles
            FROM utilisateurs u
            LEFT JOIN utilisateur_roles ur ON ur.utilisateur_id = u.id
            LEFT JOIN roles r ON r.id = ur.role_id
            WHERE u.id = $1
            GROUP BY u.id`,
            [req.user.id]
        );

        res.json({ user: result.rows[0] });

    } catch (error) {
        console.error('Erreur profil:', error);
        res.status(500).json({ error: 'Erreur serveur' });
    }
});

// POST /api/auth/logout
router.post('/logout', requireAuth, async (req, res) => {
    const token = req.headers['authorization'];

    try {
        await pool.query(
            `UPDATE sessions
             SET actif = FALSE
             WHERE token = $1`,
            [token]
        );

        await pool.query(
            `INSERT INTO logs_connexion
             (utilisateur_id, email_tentative, succes, message)
             VALUES ($1, $2, TRUE, 'Déconnexion')`,
            [req.user.id, req.user.email]
        );

        res.json({ message: 'Déconnexion réussie' });

    } catch (error) {
        console.error('Erreur logout:', error);
        res.status(500).json({ error: 'Erreur serveur' });
    }
});

// GET /api/auth/logs
router.get('/logs', requireAuth, async (req, res) => {
    try {
        const result = await pool.query(
            `SELECT *
             FROM logs_connexion
             WHERE utilisateur_id = $1
             ORDER BY date_heure DESC
             LIMIT 50`,
            [req.user.id]
        );

        res.json({ logs: result.rows });

    } catch (error) {
        console.error('Erreur logs:', error);
        res.status(500).json({ error: 'Erreur serveur' });
    }
});

module.exports = router;