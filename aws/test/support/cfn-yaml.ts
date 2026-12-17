/**
 * Reads a CloudFormation template written in YAML, for the drift test.
 *
 * The package has no YAML dependency, and CloudFormation's short-form
 * intrinsic functions (`!Ref`, `!Sub`, ...) are custom tags a generic parser
 * would have to be taught anyway. This reads the YAML that CloudFormation
 * templates are written in: block mappings and sequences, plain and quoted
 * scalars, folded and literal block scalars, flow collections, comments and
 * tags. Anything else (anchors, aliases, multi-line plain scalars, documents
 * markers, complex keys) is refused with the line it is on, so a template that
 * grows a construct this does not know fails the test loudly instead of being
 * read wrongly.
 */

export class CfnTag {
    readonly tag: string;
    readonly value: CfnValue;

    constructor(tag: string, value: CfnValue) {
        this.tag = tag;
        this.value = value;
    }
}

export type CfnValue = string | number | boolean | null | CfnTag | CfnValue[] | { [key: string]: CfnValue };

export class CfnYamlError extends Error {
    constructor(message: string, line: number) {
        super(`${message} (line ${line})`);
        this.name = 'CfnYamlError';
    }
}

interface Line {
    /** 1-based, for messages. */
    number: number;
    indent: number;
    /** The line without its indentation, its comment and trailing spaces. */
    text: string;
    /** The line as written, for block scalars, whose content keeps `#`. */
    raw: string;
}

export function parseCfnYaml(source: string): CfnValue {
    return new Reader(source).document();
}

class Reader {
    private readonly lines: Line[];
    private position = 0;

    constructor(source: string) {
        this.lines = source.replace(/\r\n/g, '\n').split('\n').map((raw, i) => {
            if (raw.includes('\t') && /^\s*\t/.test(raw)) throw new CfnYamlError('A tab in the indentation', i + 1);
            const indent = raw.length - raw.trimStart().length;
            return { number: i + 1, indent, text: stripComment(raw.slice(indent)).trimEnd(), raw };
        });
    }

    document(): CfnValue {
        const first = this.next();
        if (first === null) throw new CfnYamlError('The template is empty', 1);
        if (first.text === '---' || first.text.startsWith('%')) throw new CfnYamlError('Document markers and directives are not read', first.number);
        const value = this.node(first.indent);
        const rest = this.next();
        if (rest !== null) throw new CfnYamlError(`Unexpected content "${rest.text}"`, rest.number);
        return value;
    }

    /** The next line with content, without consuming it. */
    private next(): Line | null {
        while (this.position < this.lines.length && (this.lines[this.position] as Line).text === '') this.position++;
        return this.lines[this.position] ?? null;
    }

    private node(indent: number): CfnValue {
        const line = this.next();
        if (line === null || line.indent < indent) throw new CfnYamlError('A value is missing', line?.number ?? this.lines.length);
        return isSequenceItem(line.text) ? this.sequence(line.indent) : this.mapping(line.indent);
    }

    private mapping(indent: number): { [key: string]: CfnValue } {
        const result: { [key: string]: CfnValue } = {};
        for (let line = this.next(); line !== null && line.indent === indent && !isSequenceItem(line.text); line = this.next()) {
            const { key, rest } = splitKey(line.text, line.number);
            if (Object.hasOwn(result, key)) throw new CfnYamlError(`The key ${key} appears twice`, line.number);
            this.position++;
            result[key] = this.value(rest, indent, line.number);
        }
        const after = this.next();
        if (after !== null && after.indent > indent) throw new CfnYamlError(`Unexpected indentation before "${after.text}"`, after.number);
        return result;
    }

    private sequence(indent: number): CfnValue[] {
        const result: CfnValue[] = [];
        for (let line = this.next(); line !== null && line.indent === indent && isSequenceItem(line.text); line = this.next()) {
            const content = line.text.slice(1).trimStart();
            const column = indent + (line.text.length - content.length);
            if (content !== '' && startsMapping(content)) {
                // "- Key: value": a mapping whose keys line up with this first one.
                this.lines[this.position] = { ...line, indent: column, text: content };
                result.push(this.mapping(column));
            } else {
                this.position++;
                result.push(this.value(content, indent, line.number));
            }
        }
        const after = this.next();
        if (after !== null && after.indent > indent) throw new CfnYamlError(`Unexpected indentation before "${after.text}"`, after.number);
        return result;
    }

    /** What follows "key:" or "- ": inline, a block scalar, or a nested block. */
    private value(rest: string, parentIndent: number, lineNumber: number): CfnValue {
        if (rest.startsWith('&') || rest.startsWith('*')) throw new CfnYamlError('Anchors and aliases are not read', lineNumber);
        const tag = /^!([A-Za-z0-9]+)(?:\s+|$)/.exec(rest);
        if (tag) {
            const inner = rest.slice(tag[0].length);
            return new CfnTag(tag[1] as string, inner === '' ? this.nested(parentIndent, lineNumber) : this.value(inner, parentIndent, lineNumber));
        }
        if (/^[>|][+-]?$/.test(rest)) return this.blockScalar(rest, parentIndent);
        if (rest === '') return this.nested(parentIndent, lineNumber, true);
        const value = new Flow(rest, lineNumber).whole();
        const after = this.next();
        if (after !== null && after.indent > parentIndent) {
            throw new CfnYamlError('A plain scalar continued on the next line is not read; quote it or use a block scalar', after.number);
        }
        return value;
    }

    private nested(parentIndent: number, lineNumber: number, allowEmpty = false): CfnValue {
        const line = this.next();
        // YAML lets a mapping's sequence value start at the key's own indentation.
        if (line !== null && line.indent === parentIndent && isSequenceItem(line.text)) return this.sequence(parentIndent);
        if (line === null || line.indent <= parentIndent) {
            if (allowEmpty) return null;
            throw new CfnYamlError('A tag without a value', lineNumber);
        }
        return this.node(parentIndent + 1);
    }

    private blockScalar(header: string, parentIndent: number): string {
        const folded = header.startsWith('>');
        const chomp = header.slice(1);
        const content: string[] = [];
        let indent = -1;
        while (this.position < this.lines.length) {
            const line = this.lines[this.position] as Line;
            const blank = line.raw.trim() === '';
            if (!blank && line.indent <= parentIndent) break;
            if (!blank && indent < 0) indent = line.indent;
            content.push(blank ? '' : line.raw.slice(indent).trimEnd());
            this.position++;
        }
        while (content.length > 0 && content[content.length - 1] === '') content.pop();
        let text = '';
        if (folded) {
            for (const [i, part] of content.entries()) {
                if (i === 0) text = part;
                else if (part === '' || content[i - 1] === '') text += '\n' + part;
                else text += ' ' + part;
            }
        } else {
            text = content.join('\n');
        }
        return chomp === '-' ? text : `${text}\n`;
    }
}

function isSequenceItem(text: string): boolean {
    return text === '-' || text.startsWith('- ');
}

function startsMapping(content: string): boolean {
    if (/^["'[{!&*]/.test(content)) return false;
    return /:(?:\s|$)/.test(content.replace(/::/g, ''));
}

function splitKey(text: string, lineNumber: number): { key: string; rest: string } {
    if (text.startsWith('?')) throw new CfnYamlError('Complex keys are not read', lineNumber);
    if (text.startsWith('"') || text.startsWith('\'')) {
        const flow = new Flow(text, lineNumber);
        const key = flow.quoted();
        const rest = flow.remainder();
        if (!rest.startsWith(':')) throw new CfnYamlError('A quoted key without ":"', lineNumber);
        return { key, rest: rest.slice(1).trim() };
    }
    // The first ": " (or a final ":"); "AWS::CloudFormation::Interface:" keeps its double colons.
    const match = /^(.*?):(?:\s+(.*)|$)/.exec(text.replace(/::/g, '\u0000\u0000'));
    if (!match) throw new CfnYamlError(`Expected "key: value", got "${text}"`, lineNumber);
    const key = (match[1] as string).replace(/\u0000/g, ':');
    if (key.trim() === '' || key !== key.trim()) throw new CfnYamlError(`A malformed key in "${text}"`, lineNumber);
    return { key, rest: (match[2] ?? '').replace(/\u0000/g, ':').trim() };
}

/** A quote left open is the flow reader's to refuse; a block scalar's lines are taken as written. */
function stripComment(text: string): string {
    let quote: string | null = null;
    for (let i = 0; i < text.length; i++) {
        const c = text[i] as string;
        if (quote === '\'') {
            if (c === '\'' && text[i + 1] === '\'') i++;
            else if (c === '\'') quote = null;
        } else if (quote === '"') {
            if (c === '\\') i++;
            else if (c === '"') quote = null;
        } else if ((c === '\'' || c === '"') && (i === 0 || /[\s[{,:]/.test(text[i - 1] as string))) {
            quote = c;
        } else if (c === '#' && (i === 0 || /\s/.test(text[i - 1] as string))) {
            return text.slice(0, i);
        }
    }
    return text;
}

/** Inline values: quoted and plain scalars, flow sequences and mappings, tags. */
class Flow {
    private readonly text: string;
    private readonly lineNumber: number;
    private i = 0;

    constructor(text: string, lineNumber: number) {
        this.text = text;
        this.lineNumber = lineNumber;
    }

    whole(): CfnValue {
        const value = this.any(false);
        this.space();
        if (this.i < this.text.length) this.fail(`Unexpected "${this.text.slice(this.i)}"`);
        return value;
    }

    remainder(): string {
        return this.text.slice(this.i).trim();
    }

    quoted(): string {
        const quote = this.text[this.i];
        this.i++;
        let out = '';
        while (this.i < this.text.length) {
            const c = this.text[this.i] as string;
            if (quote === '\'') {
                if (c === '\'' && this.text[this.i + 1] === '\'') {
                    out += '\'';
                    this.i += 2;
                    continue;
                }
                if (c === '\'') {
                    this.i++;
                    return out;
                }
            } else {
                if (c === '"') {
                    this.i++;
                    return out;
                }
                if (c === '\\') {
                    const escape = this.text[this.i + 1];
                    const simple: Record<string, string> = { n: '\n', t: '\t', r: '\r', '"': '"', '\\': '\\', '/': '/', '0': '\0' };
                    if (escape !== undefined && escape in simple) {
                        out += simple[escape];
                        this.i += 2;
                        continue;
                    }
                    this.fail(`The escape \\${escape ?? ''} is not read`);
                }
            }
            out += c;
            this.i++;
        }
        return this.fail('An unterminated quoted scalar');
    }

    private any(inFlow: boolean): CfnValue {
        this.space();
        const c = this.text[this.i];
        if (c === '[') return this.sequence();
        if (c === '{') return this.mapping();
        if (c === '\'' || c === '"') return this.quoted();
        if (c === '&' || c === '*') this.fail('Anchors and aliases are not read');
        if (c === '!') {
            const tag = /^!([A-Za-z0-9]+)\s+/.exec(this.text.slice(this.i));
            if (!tag) this.fail('A tag without a value');
            this.i += (tag as RegExpExecArray)[0].length;
            return new CfnTag((tag as RegExpExecArray)[1] as string, this.any(inFlow));
        }
        return this.plain(inFlow);
    }

    private plain(inFlow: boolean): CfnValue {
        const start = this.i;
        while (this.i < this.text.length) {
            const c = this.text[this.i] as string;
            if (inFlow && (c === ',' || c === ']' || c === '}')) break;
            if (inFlow && c === ':' && /\s/.test(this.text[this.i + 1] ?? ' ')) break;
            this.i++;
        }
        const raw = this.text.slice(start, this.i).trim();
        if (raw === '') this.fail('A value is missing');
        if (/^-?(0|[1-9][0-9]*)$/.test(raw)) return Number(raw);
        if (/^-?(0|[1-9][0-9]*)\.[0-9]+$/.test(raw)) return Number(raw);
        if (raw === 'true' || raw === 'false') return raw === 'true';
        if (raw === 'null' || raw === '~') return null;
        return raw;
    }

    private sequence(): CfnValue[] {
        this.i++;
        const items: CfnValue[] = [];
        this.space();
        if (this.text[this.i] === ']') {
            this.i++;
            return items;
        }
        for (;;) {
            items.push(this.any(true));
            this.space();
            const c = this.text[this.i];
            this.i++;
            if (c === ']') return items;
            if (c !== ',') this.fail('Expected "," or "]" in a flow sequence');
        }
    }

    private mapping(): { [key: string]: CfnValue } {
        this.i++;
        const result: { [key: string]: CfnValue } = {};
        this.space();
        if (this.text[this.i] === '}') {
            this.i++;
            return result;
        }
        for (;;) {
            this.space();
            const key = this.text[this.i] === '\'' || this.text[this.i] === '"' ? this.quoted() : this.plain(true);
            if (typeof key !== 'string') this.fail('A flow mapping key must be a string');
            this.space();
            if (this.text[this.i] !== ':') this.fail('Expected ":" in a flow mapping');
            this.i++;
            if (Object.hasOwn(result, key as string)) this.fail(`The key ${String(key)} appears twice`);
            result[key as string] = this.any(true);
            this.space();
            const c = this.text[this.i];
            this.i++;
            if (c === '}') return result;
            if (c !== ',') this.fail('Expected "," or "}" in a flow mapping');
        }
    }

    private space(): void {
        while (this.text[this.i] === ' ') this.i++;
    }

    private fail(message: string): never {
        throw new CfnYamlError(message, this.lineNumber);
    }
}
