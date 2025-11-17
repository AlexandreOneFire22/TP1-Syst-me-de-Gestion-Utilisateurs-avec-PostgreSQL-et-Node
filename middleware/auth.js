const pool = require('../database/db');

async function requireAuth(req, res, next) {
    const token = req.headers['authorization'];

    if (!token) {
        return res.status(401).json({ error: 'Token manquant' });
    }

    try {
        const result = await pool.query(
            `SELECT 
                s.token,
                s.date_expiration,
                u.id,
                u.email,
                u.nom,
                u.prenom,
                u.actif
            FROM sessions s
            JOIN utilisateurs u ON u.id = s.utilisateur_id
            WHERE s.token = $1
              AND s.actif = TRUE
              AND s.date_expiration > NOW()`,
            [token]
        );

        if (result.rows.length === 0) {
            return res.status(401).json({ error: 'Token invalide ou expiré' });
        }

        const user = result.rows[0];

        if (!user.actif) {
            return res.status(403).json({ error: 'Compte désactivé' });
        }

        req.user = {
            id: user.id,
            email: user.email,
            nom: user.nom,
            prenom: user.prenom
        };

        next();

    } catch (error) {
        console.error('Erreur middleware auth:', error);
        res.status(500).json({ error: 'Erreur serveur' });
    }
}

module.exports = { requireAuth };