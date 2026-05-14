const { DataTypes } = require('sequelize');
const sequelize     = require('../config/database');

const User = sequelize.define('User', {
  id:           { type: DataTypes.INTEGER,     primaryKey: true, autoIncrement: true },
  name:         { type: DataTypes.STRING(100), allowNull: false },
  email:        { type: DataTypes.STRING(150), allowNull: false, unique: true },
  password:     { type: DataTypes.STRING(255), allowNull: true },
  googleId:     { type: DataTypes.STRING(100), allowNull: true },
  mfaSecret:    { type: DataTypes.STRING(100), allowNull: true },
  mfaEnabled:   { type: DataTypes.BOOLEAN,     defaultValue: false },
  refreshToken: { type: DataTypes.TEXT,        allowNull: true },
}, { tableName: 'users', timestamps: true });

module.exports = User;