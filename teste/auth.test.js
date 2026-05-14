const request  = require('supertest');
const app      = require('../src/app');
const sequelize = require('../src/config/database');
const User     = require('../src/models/User');


beforeAll(async () => { await sequelize.sync({ force: true }); });
afterAll(async ()  => { await sequelize.close(); });


describe('Registro e Login', () => {
  test('POST /auth/register — cria usuario', async () => {
    const res = await request(app).post('/auth/register')
      .send({ name: 'Ana', email: 'ana@test.com', password: 'Senha@123' });
    expect(res.status).toBe(201);
    expect(res.body).toHaveProperty('id');
  });


  test('POST /auth/login — retorna tokens', async () => {
    const res = await request(app).post('/auth/login')
      .send({ email: 'ana@test.com', password: 'Senha@123' });
    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('accessToken');
    expect(res.body).toHaveProperty('refreshToken');
  });


  test('POST /auth/login — 401 com senha errada', async () => {
    const res = await request(app).post('/auth/login')
      .send({ email: 'ana@test.com', password: 'errada' });
    expect(res.status).toBe(401);
  });
});


describe('Rotas protegidas', () => {
  let token;
  beforeAll(async () => {
    const r = await request(app).post('/auth/login')
      .send({ email: 'ana@test.com', password: 'Senha@123' });
    token = r.body.accessToken;
  });


  test('GET /profile — 401 sem token', async () => {
    expect((await request(app).get('/profile')).status).toBe(401);
  });


  test('GET /profile — 200 com token valido', async () => {
    const res = await request(app).get('/profile')
      .set('Authorization', `Bearer ${token}`);
    expect(res.status).toBe(200);
  });
});
