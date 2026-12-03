// Scripted tests targeting vulnerabilities

// Using Path, Node's built-in module, used to build filesystem paths 
const path = require('path');
// Using fs, Node's built-in filesystem module, used here just to delete the test database file once the tests finish
const fs = require('fs');
// Using execFileSync used to run seed.js as a one-off setup step before any tests run
const { execFileSync } = require('child_process');

// Builds an absolute path to a test database
const TEST_DB = path.join(__dirname, '..', '..', 'test.db');
// Tells server.js and seed.js to use test database, happens before server.js is required below
process.env.APP_DB = TEST_DB;
// Supplys obvious dummy JWT signing secret for this test run, not used outside test process
process.env.JWT_SECRET = 'test-only-secret-never-used-in-production';

// Uses supertest to send fake HTTP requests directly to an Express app object in memory, doesn't need to open network port
const request = require('supertest');

// Unassigned expressed app using "let" instead of "const" for now, not loaded until seeding finishes  
// inside beforeAll below, not when this file is first parsed
let app;

// Jest runs this once to set up fresh data
beforeAll(() => {
  // Runs seed.js inheriting the environment variables as above, writes to TEST_DB 
  execFileSync('node', [path.join(__dirname, '..', '..', 'seed.js')], {
    env: { ...process.env },
  });
  // Database has been seeded so now require server.js
  app = require('../../server');
});

// Jest runs this once, after every test in this file has finished
afterAll(() => {
  try {
    if (fs.existsSync(TEST_DB)) fs.unlinkSync(TEST_DB);
  } catch (e) {
  }
});

// users and their passwords
const USERS = {
  jdoe: { username: 'jdoe', password: 'password1' },   
  rsmith: { username: 'rsmith', password: 'letmein' }, 
  admin: { username: 'admin', password: 'admin' }, 
};

// Logging in as the given user (unless "anon") and returns supertest "agent", remembers cookies between requests mimicking 
// a real browser session
async function agentFor(who) {
  // Creates an agent bound to the in-memory app
  const agent = request.agent(app);
  // Anonymous visitor skips login step
  if (who !== 'anon') {
    // Submitting login form as a browser would, storing the resulting session cookie on this agent
    // eslint-disable-next-line security/detect-object-injection -- `who` is  hardcoded literal passed by our own test code 
	// (e.g. 'jdoe'), never external input. Reviewed 2026-12-03.
    await agent.post('/login').type('form').send(USERS[who]);
  }
  return agent;
}

// Test group 1: horizontal access control 
// can one user read another user's data by guessing or changing an id in the URL?
describe('horizontal access control: /claim/:id (CWE-639, WSTG-ATHZ-04)', () => {
  // Anonymous visitor (no login at all) doesn't reach claim data.
  test('anonymous visitor is redirected to login, not shown claim data', async () => {
    // Makes request directly, no agent/login/cookie at all
    const res = await request(app).get('/claim/1');
    // Redirected, not the claim page itself
    expect(res.status).toBe(302);
    // Redirecting specifically to login page
    expect(res.headers.location).toBe('/login');
  });

  // User viewing their own claim succeeds normally
  test('jdoe can view their own claim', async () => {
    // Logging in as jdoe and get a session-aware agent
    const agent = await agentFor('jdoe');
    // Claim 1 belongs to jdoe this succeeds
    const res = await agent.get('/claim/1');
    // Producing normal & successful page load
    expect(res.status).toBe(200);
    // Presents actual claim data asserting on real content, not just the status code
    expect(res.text).toContain('Dublin Coach');
  });

  // IDOR check: can jdoe view a claim that belongs to someone else?
  test('jdoe cannot view rsmith\'s claim by changing the id in the URL', async () => {
    // Logging in as jdoe
    const agent = await agentFor('jdoe');
    // Claim 3 belongs to rsmith, jdoe not able to see it
    const res = await agent.get('/claim/3');
    // 404 as claim doesn't exist for this user
    expect(res.status).toBe(404);
    // rsmith's name absent from the response as no data leaked 
    expect(res.text).not.toContain('Tesco');
  });
});

// Test group 2: vertical access control, can a lower-privileged user reach a function meant only for a higher-privileged role?
describe('vertical access control: /admin/users (CWE-862, WSTG-ATHZ-02)', () => {
  // Anonymous visitor sent to log in, not shown the admin page.
  test('anonymous visitor is redirected to login', async () => {
    const res = await request(app).get('/admin/users');
    expect(res.status).toBe(302);
  });

  // Authenticated but non-admin user to be refused
  test('a normal staff user is forbidden the user directory', async () => {
    // jdoe's role = "staff" not "admin"
    const agent = await agentFor('jdoe');
    const res = await agent.get('/admin/users');
    // 403 Forbidden no redirect or a blank page
    expect(res.status).toBe(403);
  });

  // Actual admin user allowed through and check is not blocking everyone
  test('an admin user is allowed and sees the directory', async () => {
    const agent = await agentFor('admin');
    const res = await agent.get('/admin/users');
    expect(res.status).toBe(200);
    // Real user data is in the response
    expect(res.text).toContain('jdoe');
  });
});

// Test group 3: field-level authorisation, can a user set a field on themselves that they should never be allowed to control, like setting their role?
describe('field-level authorisation: /profile (CWE-915)', () => {
  test('a user cannot grant themselves the admin role via extra fields', async () => {
    // Logging in as staff user
    const agent = await agentFor('jdoe');
    // Attempts attack by submitting a role field alongside the legitimate name field
    await agent.post('/profile').type('form').send({ name: 'Jane D.', role: 'admin' });

    // Proveing the data was never changed, logging in again to issue a brand-new JWT whose role claim is read fresh from the database
    const check = await agentFor('jdoe');
    // Showing attack doesn't work as jdoe's role did not change to admin
    const res = await check.get('/admin/users');
    expect(res.status).toBe(403);
  });
});