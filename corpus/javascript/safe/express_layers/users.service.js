class UserService {
  constructor(db) {
    this.db = db;
  }

  async find(name) {
    return this.db.query("SELECT * FROM users WHERE name = ?", [name]);
  }

  async page(number) {
    return this.db.query("SELECT * FROM users LIMIT 20 OFFSET " + Number(number) * 20);
  }
}

module.exports = { UserService };
