const express = require('express');
const mysql = require('mysql');

const app = express();

// Database connection setup
const db = mysql.createConnection({
    host: 'localhost',
    user: 'dbuser',
    password: 'dbpass',
    database: 'testdb'
});

db.connect();

// Vulnerable endpoint demonstrating the false negative
app.get('/user-data', (req, res) => {
    // First query: Parameterized (safe) - reads from database
    // This should be treated as a taint source when "low probability findings" is enabled
    db.query('SELECT name FROM data_table WHERE id = ?', [req.query.id], (err, results) => {
        if (err) {
            return res.status(500).json({ error: 'Database error' });
        }

        if (results.length === 0) {
            return res.status(404).json({ error: 'User not found' });
        }

        // VULNERABILITY: Second query uses data from first query without sanitization
        // The data from results[0].name (tainted source) is directly interpolated
        // into a template literal, creating SQL injection vulnerability
        db.query(`SELECT * FROM data_table WHERE name = '${results[0].name}'`, (err, data) => {
            if (err) {
                return res.status(500).json({ error: 'Database error' });
            }

            res.json(data);
        });
    });
    req.on()
});

// Expected finding:
// CWE-89: SQL Injection
// Severity: High
//
// The vulnerability occurs because:
// 1. User input (req.query.id) flows into the first query
// 2. Results from the first query (database read) should be treated as tainted
// 3. The tainted data (results[0].name) is used in string interpolation in the second query
// 4. SAST tools may not recognize this pattern across async callbacks
//
// Attack scenario:
// If an attacker can control the 'name' field in the database (via a previous insertion),
// they can inject SQL through the second query. For example, if name contains:
// "admin' OR '1'='1"
// The resulting query becomes:
// SELECT * FROM data_table WHERE name = 'admin' OR '1'='1'

app.listen(3000, () => {
    console.log('Server running on port 3000');
});