/**
 * Reads Terraform's native syntax (HCL) into a syntax tree, for the drift test.
 *
 * A copy of the AWS connector's reader (aws/test/support/hcl.ts): each connector is its own
 * package and cannot import another's tests, so the two copies stay identical until the reader
 * moves into the core package.
 *
 * It is a tokenizer and recursive-descent parser for the HCL language
 * (https://github.com/hashicorp/hcl/blob/main/hclsyntax/spec.md): bodies of
 * attributes and labelled blocks, and the full expression grammar the module
 * uses - literals, string templates with interpolation, references, attribute
 * and index access, function calls, tuples, objects, `for` expressions, unary,
 * binary and conditional operators. Template directives (`%{ }`), heredocs and
 * splats are refused with the line they are on, so the module cannot grow a
 * construct this misreads.
 */

export type Expr =
    | { kind: 'literal'; value: string | number | boolean | null }
    | { kind: 'template'; parts: Array<string | Expr> }
    | { kind: 'variable'; name: string }
    | { kind: 'attr'; object: Expr; name: string }
    | { kind: 'index'; object: Expr; key: Expr }
    | { kind: 'call'; name: string; args: Expr[]; expandFinal: boolean }
    | { kind: 'tuple'; items: Expr[] }
    | { kind: 'object'; items: Array<{ key: Expr; value: Expr }> }
    | { kind: 'conditional'; condition: Expr; then: Expr; else: Expr }
    | { kind: 'binary'; op: string; left: Expr; right: Expr }
    | { kind: 'unary'; op: string; operand: Expr }
    | { kind: 'for'; keyVar: string | null; valueVar: string; collection: Expr; key: Expr | null; value: Expr; condition: Expr | null; grouping: boolean };

export interface Body {
    attributes: Map<string, Expr>;
    blocks: Block[];
}

export interface Block {
    type: string;
    labels: string[];
    body: Body;
    line: number;
}

export class HclError extends Error {
    constructor(message: string, file: string, line: number) {
        super(`${file}:${line}: ${message}`);
        this.name = 'HclError';
    }
}

type TokenKind = 'ident' | 'number' | 'template' | 'punct' | 'newline' | 'eof';

interface Token {
    kind: TokenKind;
    text: string;
    line: number;
    /** A template's literal parts and the tokens of each interpolation. */
    parts?: Array<string | Token[]>;
}

const PUNCTUATION = ['...', '==', '!=', '<=', '>=', '&&', '||', '=>', '=', '<', '>', '+', '-', '*', '/', '%', '!', '?', ':', '.', ',', '(', ')', '[', ']', '{', '}'];

export function parseHcl(source: string, file: string): Body {
    const tokens = new Lexer(source, file).all();
    return new Parser(tokens, file).parseFile();
}

class Lexer {
    private readonly source: string;
    private readonly file: string;
    private i = 0;
    private line = 1;

    constructor(source: string, file: string) {
        this.source = source.replace(/\r\n/g, '\n');
        this.file = file;
    }

    all(): Token[] {
        const tokens = this.until(null);
        tokens.push({ kind: 'eof', text: '', line: this.line });
        return tokens;
    }

    /** Tokens up to the `}` that closes an interpolation (or the end, for the file). */
    private until(closing: '}' | null): Token[] {
        const tokens: Token[] = [];
        let depth = 0;
        while (this.i < this.source.length) {
            const c = this.source[this.i] as string;
            if (c === ' ' || c === '\t') {
                this.i++;
            } else if (c === '\n') {
                tokens.push({ kind: 'newline', text: '\n', line: this.line });
                this.line++;
                this.i++;
            } else if (c === '#' || this.source.startsWith('//', this.i)) {
                while (this.i < this.source.length && this.source[this.i] !== '\n') this.i++;
            } else if (this.source.startsWith('/*', this.i)) {
                const end = this.source.indexOf('*/', this.i + 2);
                if (end < 0) this.fail('An unterminated comment');
                for (const ch of this.source.slice(this.i, end)) if (ch === '\n') this.line++;
                this.i = end + 2;
            } else if (this.source.startsWith('<<', this.i) && /^<<-?[A-Za-z]/.test(this.source.slice(this.i, this.i + 4))) {
                this.fail('Heredocs are not read');
            } else if (c === '"') {
                tokens.push(this.template());
            } else if (/[0-9]/.test(c)) {
                const match = /^[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(this.source.slice(this.i)) as RegExpExecArray;
                tokens.push({ kind: 'number', text: match[0], line: this.line });
                this.i += match[0].length;
            } else if (/[A-Za-z_]/.test(c)) {
                const match = /^[A-Za-z_][A-Za-z0-9_-]*/.exec(this.source.slice(this.i)) as RegExpExecArray;
                tokens.push({ kind: 'ident', text: match[0], line: this.line });
                this.i += match[0].length;
            } else {
                const punct = PUNCTUATION.find(p => this.source.startsWith(p, this.i));
                if (!punct) this.fail(`Unexpected character "${c}"`);
                if (closing !== null && punct === '{') depth++;
                if (closing !== null && punct === '}') {
                    if (depth === 0) {
                        this.i++;
                        return tokens;
                    }
                    depth--;
                }
                tokens.push({ kind: 'punct', text: punct as string, line: this.line });
                this.i += (punct as string).length;
            }
        }
        if (closing !== null) this.fail('An unterminated interpolation');
        return tokens;
    }

    private template(): Token {
        const line = this.line;
        const parts: Array<string | Token[]> = [];
        let literal = '';
        this.i++;
        for (;;) {
            if (this.i >= this.source.length) this.fail('An unterminated string');
            const c = this.source[this.i] as string;
            if (c === '"') {
                this.i++;
                break;
            }
            if (c === '\n') this.fail('A string may not span lines');
            if (c === '\\') {
                const escape = this.source[this.i + 1] as string;
                const simple: Record<string, string> = { n: '\n', r: '\r', t: '\t', '"': '"', '\\': '\\' };
                if (escape in simple) {
                    literal += simple[escape];
                    this.i += 2;
                } else if (escape === 'u' || escape === 'U') {
                    const digits = escape === 'u' ? 4 : 8;
                    const hex = this.source.slice(this.i + 2, this.i + 2 + digits);
                    if (!new RegExp(`^[0-9A-Fa-f]{${digits}}$`).test(hex)) this.fail('A malformed unicode escape');
                    literal += String.fromCodePoint(parseInt(hex, 16));
                    this.i += 2 + digits;
                } else {
                    this.fail(`The escape \\${escape} is not valid`);
                }
            } else if (this.source.startsWith('$${', this.i) || this.source.startsWith('%%{', this.i)) {
                literal += this.source.slice(this.i + 1, this.i + 3);
                this.i += 3;
            } else if (this.source.startsWith('${', this.i)) {
                if (literal !== '') parts.push(literal);
                literal = '';
                this.i += 2;
                if (this.source[this.i] === '~') this.fail('Template strip markers are not read');
                parts.push(this.until('}'));
            } else if (this.source.startsWith('%{', this.i)) {
                this.fail('Template directives are not read');
            } else {
                literal += c;
                this.i++;
            }
        }
        if (literal !== '' || parts.length === 0) parts.push(literal);
        return { kind: 'template', text: '"', line, parts };
    }

    private fail(message: string): never {
        throw new HclError(message, this.file, this.line);
    }
}

class Parser {
    private readonly tokens: Token[];
    private readonly file: string;
    private position = 0;
    /** Inside parentheses, brackets or an object, where newlines mean nothing. */
    private nesting = 0;

    constructor(tokens: Token[], file: string) {
        this.tokens = tokens;
        this.file = file;
    }

    parseFile(): Body {
        const body = this.body(false);
        this.expect('eof');
        return body;
    }

    private body(inBlock: boolean): Body {
        const body: Body = { attributes: new Map(), blocks: [] };
        for (;;) {
            this.skipNewlines();
            const token = this.peekRaw();
            if (token.kind === 'eof' || (inBlock && token.text === '}')) return body;
            if (token.kind !== 'ident') this.fail(`Expected an attribute or a block, got "${token.text}"`, token);
            this.advance();
            const next = this.peekRaw();
            if (next.text === '=' && next.kind === 'punct') {
                this.advance();
                if (body.attributes.has(token.text)) this.fail(`The attribute ${token.text} is set twice`, token);
                body.attributes.set(token.text, this.expression());
                this.endOfItem();
            } else {
                const labels: string[] = [];
                while (this.peekRaw().kind === 'template' || this.peekRaw().kind === 'ident') {
                    const label = this.peekRaw();
                    this.advance();
                    if (label.kind === 'ident') labels.push(label.text);
                    else {
                        const parts = label.parts ?? [];
                        if (parts.length !== 1 || typeof parts[0] !== 'string') this.fail('A block label must be a plain string', label);
                        labels.push(parts[0] as string);
                    }
                }
                const open = this.peekRaw();
                if (open.text !== '{') this.fail(`Expected "{" to open the ${token.text} block`, open);
                this.advance();
                const saved = this.nesting;
                this.nesting = 0;
                const inner = this.body(true);
                this.nesting = saved;
                this.expectPunct('}');
                body.blocks.push({ type: token.text, labels, body: inner, line: token.line });
                this.endOfItem();
            }
        }
    }

    private endOfItem(): void {
        const token = this.peekRaw();
        if (token.kind === 'newline' || token.kind === 'eof' || token.text === '}') return;
        this.fail(`Expected a new line, got "${token.text}"`, token);
    }

    expression(): Expr {
        const condition = this.binary(0);
        if (this.isPunct('?')) {
            this.advance();
            const then = this.expression();
            this.expectPunct(':');
            const otherwise = this.expression();
            return { kind: 'conditional', condition, then, else: otherwise };
        }
        return condition;
    }

    private static readonly LEVELS: string[][] = [['||'], ['&&'], ['==', '!='], ['<', '>', '<=', '>='], ['+', '-'], ['*', '/', '%']];

    private binary(level: number): Expr {
        if (level >= Parser.LEVELS.length) return this.unary();
        let left = this.binary(level + 1);
        while (this.peek().kind === 'punct' && (Parser.LEVELS[level] as string[]).includes(this.peek().text)) {
            const op = this.next().text;
            left = { kind: 'binary', op, left, right: this.binary(level + 1) };
        }
        return left;
    }

    private unary(): Expr {
        if (this.isPunct('!') || this.isPunct('-')) {
            const op = this.next().text;
            return { kind: 'unary', op, operand: this.unary() };
        }
        return this.postfix(this.primary());
    }

    private postfix(expr: Expr): Expr {
        for (;;) {
            if (this.isPunct('.')) {
                this.advance();
                const name = this.next();
                if (name.text === '*' || name.kind === 'punct') this.fail('Splat expressions are not read', name);
                if (name.kind === 'number') expr = { kind: 'index', object: expr, key: { kind: 'literal', value: Number(name.text) } };
                else if (name.kind === 'ident') expr = { kind: 'attr', object: expr, name: name.text };
                else this.fail(`Expected an attribute name, got "${name.text}"`, name);
            } else if (this.isPunct('[')) {
                this.advance();
                this.nesting++;
                if (this.isPunct('*')) this.fail('Splat expressions are not read', this.peek());
                const key = this.expression();
                this.expectPunct(']');
                this.nesting--;
                expr = { kind: 'index', object: expr, key };
            } else {
                return expr;
            }
        }
    }

    private primary(): Expr {
        const token = this.next();
        if (token.kind === 'number') return { kind: 'literal', value: Number(token.text) };
        if (token.kind === 'template') return this.template(token);
        if (token.kind === 'ident') {
            if (token.text === 'true' || token.text === 'false') return { kind: 'literal', value: token.text === 'true' };
            if (token.text === 'null') return { kind: 'literal', value: null };
            if (this.isPunct('(')) return this.call(token.text);
            return { kind: 'variable', name: token.text };
        }
        if (token.text === '(') {
            this.nesting++;
            const inner = this.expression();
            this.expectPunct(')');
            this.nesting--;
            return inner;
        }
        if (token.text === '[') return this.tuple();
        if (token.text === '{') return this.object();
        return this.fail(`Unexpected "${token.text}" in an expression`, token);
    }

    private template(token: Token): Expr {
        const parts: Array<string | Expr> = [];
        for (const part of token.parts ?? []) {
            if (typeof part === 'string') {
                parts.push(part);
            } else {
                const inner = new Parser([...part, { kind: 'eof', text: '', line: token.line }], this.file);
                inner.nesting = 1;
                const expr = inner.expression();
                inner.skipNewlines();
                inner.expect('eof');
                parts.push(expr);
            }
        }
        if (parts.length === 1 && typeof parts[0] === 'string') return { kind: 'literal', value: parts[0] };
        return { kind: 'template', parts };
    }

    private call(name: string): Expr {
        this.expectPunct('(');
        this.nesting++;
        const args: Expr[] = [];
        let expandFinal = false;
        while (!this.isPunct(')')) {
            args.push(this.expression());
            if (this.isPunct('...')) {
                this.advance();
                expandFinal = true;
            }
            if (!this.isPunct(',')) break;
            this.advance();
        }
        this.expectPunct(')');
        this.nesting--;
        return { kind: 'call', name, args, expandFinal };
    }

    private tuple(): Expr {
        this.nesting++;
        if (this.isIdent('for')) {
            const result = this.forExpression(']');
            this.nesting--;
            return result;
        }
        const items: Expr[] = [];
        while (!this.isPunct(']')) {
            items.push(this.expression());
            if (!this.isPunct(',')) break;
            this.advance();
        }
        this.expectPunct(']');
        this.nesting--;
        return { kind: 'tuple', items };
    }

    private object(): Expr {
        this.nesting++;
        if (this.isIdent('for')) {
            const result = this.forExpression('}');
            this.nesting--;
            return result;
        }
        const items: Array<{ key: Expr; value: Expr }> = [];
        // Items are separated by commas or new lines, so newlines matter here.
        this.nesting--;
        for (;;) {
            this.skipNewlines();
            if (this.isPunct('}')) break;
            const keyToken = this.peek();
            let key: Expr;
            if (keyToken.kind === 'ident' && (this.peekAt(1).text === '=' || this.peekAt(1).text === ':')) {
                this.advance();
                key = { kind: 'literal', value: keyToken.text };
            } else {
                this.nesting++;
                key = this.expression();
                this.nesting--;
            }
            const separator = this.next();
            if (separator.text !== '=' && separator.text !== ':') this.fail(`Expected "=" after an object key, got "${separator.text}"`, separator);
            this.nesting++;
            const value = this.expression();
            this.nesting--;
            items.push({ key, value });
            const after = this.peekRaw();
            if (after.text === ',') this.advance();
            else if (after.kind !== 'newline' && after.text !== '}') this.fail(`Expected "," or a new line in an object, got "${after.text}"`, after);
        }
        this.expectPunct('}');
        return { kind: 'object', items };
    }

    private forExpression(closing: ']' | '}'): Expr {
        this.advance();
        const first = this.expect('ident').text;
        let keyVar: string | null = null;
        let valueVar = first;
        if (this.isPunct(',')) {
            this.advance();
            keyVar = first;
            valueVar = this.expect('ident').text;
        }
        if (!this.isIdent('in')) this.fail('Expected "in" in a for expression', this.peek());
        this.advance();
        const collection = this.expression();
        this.expectPunct(':');
        let key: Expr | null = null;
        let value = this.expression();
        let grouping = false;
        if (closing === '}') {
            this.expectPunct('=>');
            key = value;
            value = this.expression();
            if (this.isPunct('...')) {
                this.advance();
                grouping = true;
            }
        }
        let condition: Expr | null = null;
        if (this.isIdent('if')) {
            this.advance();
            condition = this.expression();
        }
        this.expectPunct(closing);
        return { kind: 'for', keyVar, valueVar, collection, key, value, condition, grouping };
    }

    /** Consumes the token peek() returned. */
    private advance(): void {
        this.position = this.significant() + 1;
    }

    private skipNewlines(): void {
        while (this.tokens[this.position]?.kind === 'newline') this.position++;
    }

    private peekRaw(): Token {
        return this.tokens[this.position] as Token;
    }

    /** The index of the next token that matters here: newlines are skipped inside brackets. Moves nothing. */
    private significant(): number {
        let index = this.position;
        if (this.nesting > 0) while (this.tokens[index]?.kind === 'newline') index++;
        return index;
    }

    private peek(): Token {
        return this.tokens[this.significant()] as Token;
    }

    private peekAt(offset: number): Token {
        let index = this.position;
        let seen = 0;
        for (;;) {
            const token = this.tokens[index] as Token;
            if (token.kind === 'eof') return token;
            if (token.kind !== 'newline' || this.nesting === 0) {
                if (seen === offset) return token;
                seen++;
            }
            index++;
        }
    }

    private next(): Token {
        const index = this.significant();
        const token = this.tokens[index] as Token;
        this.position = token.kind === 'eof' ? index : index + 1;
        return token;
    }

    private isPunct(text: string): boolean {
        const token = this.peek();
        return token.kind === 'punct' && token.text === text;
    }

    private isIdent(text: string): boolean {
        const token = this.peek();
        return token.kind === 'ident' && token.text === text;
    }

    private expect(kind: TokenKind): Token {
        const token = this.next();
        if (token.kind !== kind) this.fail(`Expected ${kind}, got "${token.text}"`, token);
        return token;
    }

    private expectPunct(text: string): void {
        const token = this.next();
        if (token.kind !== 'punct' || token.text !== text) this.fail(`Expected "${text}", got "${token.text || token.kind}"`, token);
    }

    private fail(message: string, token: Token): never {
        throw new HclError(message, this.file, token.line);
    }
}
