import express from 'express';
import { createUser, getProfile, login, refreshToken } from '../controlllers/userController.js';
import { authenticateToken } from '../middlewares/auth.js';

const router = express.Router();

router.post('/register', createUser);
router.post('/login', login);
router.post('/refresh', refreshToken);
router.get('/me', authenticateToken, getProfile);

export default router;
