import dotenv from 'dotenv';
dotenv.config();
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import compression from 'compression';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import pool from './database.js';
import userRoutes from './routes/userRoutes.js';

const app = express();

app.use(helmet());
app.use(morgan('dev'));
app.use(compression());
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

app.use(rateLimit({ windowMs: 15 * 60 * 1000, max: 200 }));

app.use('/api/users', userRoutes);

app.get('/', (req, res) => res.json({ ok: true }));

app.get('/health', (req, res) => res.send('OK'));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server listening on port ${PORT}`));
