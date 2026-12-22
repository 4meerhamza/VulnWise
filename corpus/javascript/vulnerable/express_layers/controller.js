exports.calculate = (req, res) => {
  const { formula } = req.query;
  const answer = new Function("return " + formula)(); // EXPECT: codei
  res.json({ answer });
};
