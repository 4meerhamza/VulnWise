class UserService {
  constructor(db) {
    this.db = db;
  }

  async find(name) {
    return this.db.query("SELECT * FROM users WHERE name = '" + name + "'"); // EXPECT: sqli
  }
}

module.exports = { UserService };
