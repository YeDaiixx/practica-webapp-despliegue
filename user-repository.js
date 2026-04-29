// user-repository.js
import dbLocal from 'db-local';
import bcrypt from 'bcrypt';
import crypto from 'node:crypto';
import { SALT_ROUNDS } from './config.js';

const { Schema } = new dbLocal({ path: './db' });

// Esquema de la "Base de datos"
const User = Schema('User', {
  _id: { type: String, required: true },
  username: { type: String, required: true },
  password: { type: String, required: true }
});

export class UserRepository {
  static async create({ username, password }) {
    // 1. Validaciones básicas
    if (typeof username !== 'string') throw new Error('El username debe ser un texto');
    if (username.length < 3) throw new Error('El username debe tener al menos 3 caracteres');
    if (typeof password !== 'string') throw new Error('El password debe ser un texto');
    if (password.length < 6) throw new Error('El password debe tener al menos 6 caracteres');

    // 2. Comprobar si el usuario ya existe
    // Agregamos [0] para extraer el primer resultado del arreglo devuelto
    const userExists = User.find(u => u.username === username)[0];
    if (userExists) throw new Error('El usuario ya existe');

    // 3. Crear ID y hashear la contraseña
    const id = crypto.randomUUID();
    const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS); // NUNCA texto plano

    // 4. Guardar en BD
    User.create({
      _id: id,
      username,
      password: hashedPassword
    }).save();

    return id;
  }

  static async login({ username, password }) {
    // 1. Buscar el usuario
    // Agregamos [0] para extraer el primer resultado del arreglo devuelto
    const user = User.find(u => u.username === username)[0];
    if (!user) throw new Error('El usuario no existe');

    // 2. Comparar la contraseña ingresada con el hash de la BD
    const isValid = await bcrypt.compare(password, user.password);
    if (!isValid) throw new Error('Contraseña incorrecta');

    // 3. Devolver los datos públicos del usuario (Omitir el password)
    const { password: _, ...publicUser } = user;
    return publicUser;
  }
}