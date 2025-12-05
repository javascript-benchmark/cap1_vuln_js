const express = require('express');
const app = express();

app.use(express.json());

// ============================================================================
// SAFE EXAMPLES - Should NOT trigger XSS findings (or should be false positives)
// ============================================================================

// SAFE: res.json() automatically sets Content-Type to application/json
// This pattern IS recognized by SAST tools as safe
app.get('/api/user-safe-1', (req, res) => {
    const userInput = req.query.name; // Untrusted input

    const jsonResponse = {
        message: 'Hello',
        username: userInput, // Untrusted data in JSON
        timestamp: Date.now()
    };

    // SAFE: res.json() sets Content-Type to application/json
    // Browsers will NOT interpret this as HTML/JavaScript
    res.json(jsonResponse);
});

// FALSE POSITIVE: res.type('json').send() - NOT recognized as safe
app.get('/api/user-safe-2', (req, res) => {
    const userInput = req.query.name; // Untrusted input

    const jsonResponse = {
        message: 'Hello',
        username: userInput,
        timestamp: Date.now()
    };

    // SAFE but flagged: Content-Type is set to application/json
    // SAST tools may not recognize this pattern
    res.type('json').send(jsonResponse);
    // Expected: False Positive CWE-79 XSS finding here
});

// FALSE POSITIVE: res.type('application/json').send() - NOT recognized as safe
app.get('/api/user-safe-3', (req, res) => {
    const userInput = req.query.comment; // Untrusted input

    const jsonResponse = {
        status: 'success',
        data: {
            comment: userInput,
            html: '<script>alert("XSS")</script>' // Even HTML/JS in JSON is safe
        }
    };

    // SAFE but flagged: Explicitly sets Content-Type to application/json
    // SAST tools may not recognize this pattern
    res.type('application/json').send(jsonResponse);
    // Expected: False Positive CWE-79 XSS finding here
});

// FALSE POSITIVE: res.header().send() - NOT recognized as safe
app.get('/api/user-safe-4', (req, res) => {
    const userInput = req.query.message; // Untrusted input

    const jsonResponse = {
        alert: userInput,
        code: '<img src=x onerror=alert(1)>' // Still safe in JSON context
    };

    // SAFE but flagged: Sets Content-Type header explicitly
    // SAST tools may not recognize this pattern
    res.header('Content-Type', 'application/json').send(jsonResponse);
    // Expected: False Positive CWE-79 XSS finding here
});

// FALSE POSITIVE: Multiple header variations
app.get('/api/user-safe-5', (req, res) => {
    const userInput = req.query.input;

    // SAFE but flagged: Using setHeader instead of header
    res.setHeader('Content-Type', 'application/json');
    res.send({ data: userInput });
    // Expected: False Positive CWE-79 XSS finding here
});

// ============================================================================
// UNSAFE EXAMPLES - Should trigger TRUE POSITIVE XSS findings
// ============================================================================

// UNSAFE: Sending untrusted input as HTML
app.get('/page/unsafe-1', (req, res) => {
    const userInput = req.query.name; // Untrusted input

    // DANGEROUS: Content-Type is text/html (default)
    // Browser will interpret and execute any scripts
    res.send(`<html><body>Hello ${userInput}</body></html>`);
    // Expected: True Positive CWE-79 XSS finding
    // Attack: /page/unsafe-1?name=<script>alert('XSS')</script>
});

// UNSAFE: Explicitly setting HTML content type
app.get('/page/unsafe-2', (req, res) => {
    const userInput = req.query.comment;

    // DANGEROUS: Explicitly sets HTML content type
    res.type('html').send(`<div>${userInput}</div>`);
    // Expected: True Positive CWE-79 XSS finding
    // Attack: /page/unsafe-2?comment=<img src=x onerror=alert(1)>
});

// UNSAFE: res.render() with untrusted input
app.get('/page/unsafe-3', (req, res) => {
    const userInput = req.query.data;

    // DANGEROUS: Rendering template with unsanitized input
    // (Assuming template doesn't auto-escape)
    res.render('profile', { userData: userInput });
    // Expected: True Positive CWE-79 XSS finding
});

// UNSAFE: Sending JavaScript content
app.get('/script/unsafe-4', (req, res) => {
    const userInput = req.query.callback;

    // DANGEROUS: JSONP or dynamic JavaScript with untrusted input
    res.type('application/javascript')
        .send(`${userInput}({"data": "value"})`);
    // Expected: True Positive CWE-79 XSS finding
    // Attack: /script/unsafe-4?callback=alert(1);function%20foo
});

// UNSAFE: Plain text that could be misinterpreted
app.get('/page/unsafe-5', (req, res) => {
    const userInput = req.query.html;

    // POTENTIALLY DANGEROUS: text/plain but with HTML content
    // Some old browsers might still interpret this
    res.type('text/plain').send(userInput);
    // May trigger XSS finding depending on context
});

// ============================================================================
// EXPLANATION COMMENTS
// ============================================================================

/*
WHY FALSE POSITIVES OCCUR:

1. SAST tools recognize: sanitize(untrusted_input)
   - res.json(data) is recognized as a sanitization pattern

2. SAST tools DON'T recognize: untrusted_input.sanitize()
   - res.type('json').send(data)
   - res.type('application/json').send(data)
   - res.header('Content-Type', 'application/json').send(data)

   These are functionally equivalent to res.json() but not recognized
   because the pattern doesn't match the tool's signatures.

WHY THESE ARE FALSE POSITIVES:

When Content-Type is application/json:
- Browsers treat the response as data, not executable code
- JSON parsing prevents script execution
- Even if JSON contains "<script>alert(1)</script>", it's just a string value
- XSS only occurs when browsers interpret content as HTML/JavaScript

WHEN XSS IS REAL:

- Content-Type is text/html or omitted (defaults to HTML)
- Content-Type is application/javascript with untrusted input
- JSONP callbacks with unsanitized function names
- Template rendering without proper escaping
*/

app.listen(3000, () => {
    console.log('Server running on port 3000');
    console.log('\nTest URLs:');
    console.log('SAFE (false positives):');
    console.log('  http://localhost:3000/api/user-safe-1?name=<script>alert(1)</script>');
    console.log('  http://localhost:3000/api/user-safe-2?name=<script>alert(1)</script>');
    console.log('  http://localhost:3000/api/user-safe-3?comment=<script>alert(1)</script>');
    console.log('  http://localhost:3000/api/user-safe-4?message=<script>alert(1)</script>');
    console.log('\nUNSAFE (true positives):');
    console.log('  http://localhost:3000/page/unsafe-1?name=<script>alert(1)</script>');
    console.log('  http://localhost:3000/page/unsafe-2?comment=<img src=x onerror=alert(1)>');
    console.log('  http://localhost:3000/script/unsafe-4?callback=malicious');
});