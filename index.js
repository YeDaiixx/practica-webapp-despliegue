// index.js
import express from 'express';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';
import { PORT, SECRET_JWT_KEY } from './config.js';
import { UserRepository } from './user-repository.js';

const app = express();

// Middlewares
app.use(express.json()); // Para entender el req.body
app.use(cookieParser()); // Para leer las cookies fácilmente
app.set('view engine', 'ejs'); // Motor de plantillas

// Middleware global para extraer la sesión del token
app.use((req, res, next) => {
  const token = req.cookies.access_token;
  req.session = { user: null };

  try {
    if (token) {
      const data = jwt.verify(token, SECRET_JWT_KEY);
      req.session.user = data; // Guardamos los datos del token en la request
    }
  } catch (error) {
    // Si el token expira o es inválido, simplemente la sesión será null
    req.session.user = null;
  }
  next();
});

// Rutas de Vistas
app.get('/', (req, res) => {
  const { user } = req.session;
  res.render('index', { user });
});

app.get('/protected', (req, res) => {
  const { user } = req.session;
  if (!user) return res.status(403).send('Acceso no autorizado');
  
  res.render('protected', { user });
});

// Endpoints de API
app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  try {
    const id = await UserRepository.create({ username, password });
    res.send({ id });
  } catch (error) {
    res.status(400).send(error.message);
  }
});

app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  try {
    const user = await UserRepository.login({ username, password });

    // Generar el JWT
    const token = jwt.sign(
      { id: user._id, username: user.username }, 
      SECRET_JWT_KEY, 
      { expiresIn: '1h' } // El token expira en 1 hora
    );

    // Guardar el token en una Cookie segura
    res.cookie('access_token', token, {
      httpOnly: true, // No accesible mediante JavaScript (Previene ataques XSS)
      secure: process.env.NODE_ENV === 'production', // Solo HTTPS en producción
      sameSite: 'strict', // Solo se envía en peticiones del mismo dominio (Previene CSRF)
      maxAge: 1000 * 60 * 60 // 1 hora
    }).send({ user });
    
  } catch (error) {
    res.status(401).send(error.message);
  }
});

app.post('/logout', (req, res) => {
  res.clearCookie('access_token').send('Logout exitoso');
});

// Levantar el servidor
app.listen(PORT, () => {
  console.log(`Servidor corriendo en puerto ${PORT}`);
});