import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import pool from '../database.js';

const SALT_ROUNDS = parseInt(process.env.SALT_ROUNDS || '10', 10);

function generateAccessToken(payload) {
	return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: process.env.ACCESS_TOKEN_EXPIRES_IN || '15m' });
}

function generateRefreshToken(payload) {
	return jwt.sign(payload, process.env.JWT_SECRET, { expiresIn: process.env.REFRESH_TOKEN_EXPIRES_IN || '7d' });
}

export async function createUser(req, res) {
	const { username, password } = req.body;
	if (!username || !password) return res.status(400).json({ message: 'username and password required' });
	const hashed = await bcrypt.hash(password, SALT_ROUNDS);

	try {
		const [result] = await pool.execute('INSERT INTO users (username, password) VALUES (?, ?)', [username, hashed]);
		const userId = result.insertId;
		const accessToken = generateAccessToken({ id: userId, username });
		const refreshToken = generateRefreshToken({ id: userId, username });
		return res.status(201).json({ id: userId, username, accessToken, refreshToken });
	} catch (err) {
		console.error(err);
		return res.status(500).json({ message: 'database error' });
	}
}

export async function getProfile(req, res) {
	const userId = req.user && req.user.id;
	if (!userId) return res.status(400).json({ message: 'invalid user' });

	try {
		const [rows] = await pool.execute('SELECT id, username FROM users WHERE id = ?', [userId]);
		if (!rows || rows.length === 0) return res.status(404).json({ message: 'not found' });
		return res.json(rows[0]);
	} catch (err) {
		console.error(err);
		return res.status(500).json({ message: 'database error' });
	}
}

export async function login(req, res) {
	const { username, password } = req.body;
	if (!username || !password) return res.status(400).json({ message: 'username and password required' });

	try {
		const [rows] = await pool.execute('SELECT id, username, password FROM users WHERE username = ?', [username]);
		if (!rows || rows.length === 0) return res.status(401).json({ message: 'invalid credentials' });
		const user = rows[0];
		const match = await bcrypt.compare(password, user.password);
		if (!match) return res.status(401).json({ message: 'invalid credentials' });
		const accessToken = generateAccessToken({ id: user.id, username: user.username });
		const refreshToken = generateRefreshToken({ id: user.id, username: user.username });
		return res.json({ id: user.id, username: user.username, accessToken, refreshToken });
	} catch (err) {
		console.error(err);
		return res.status(500).json({ message: 'database error' });
	}
}

export function refreshToken(req, res) {
	const { token } = req.body;
	if (!token) return res.status(401).json({ message: 'missing token' });

	jwt.verify(token, process.env.JWT_SECRET, (err, payload) => {
		if (err) return res.status(403).json({ message: 'invalid token' });
		const accessToken = generateAccessToken({ id: payload.id, username: payload.username });
		const refreshToken = generateRefreshToken({ id: payload.id, username: payload.username });
		return res.json({ accessToken, refreshToken });
	});
}
