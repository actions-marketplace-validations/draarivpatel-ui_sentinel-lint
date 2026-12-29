/**
 * Follow untrusted environment values through one PowerShell run script. A
 * small reader turns the script into a tree in one pass over the text. The
 * tree is then walked in the order in which it runs, with the values that each
 * variable can hold. It is not the whole grammar: what it does not know is
 * read as a plain word.
 */

import { findExpressions } from './expressions.mjs';

const MAX_NESTING = 64;
const MAX_NESTED_SCRIPTS = 8;
const MAX_MEMBERS = 256;
const MAX_PASSES = 5;
const WORK_LIMIT = 400_000;

// PowerShell reads curly quotes as string quotes and long dashes as "-".
const SINGLE_QUOTES = "'\u2018\u2019\u201a\u201b";
const DOUBLE_QUOTES = '"\u201c\u201d\u201e';
const DASHES = '-\u2013\u2014\u2015';
const VARIABLE = /\$(?:\{((?:[^}`]|`[^])*)\}|((?:[\p{L}\p{N}_?]+|:(?=[\p{L}\p{N}_]))+|[$^]))/uy;
const NUMBER = /^(?:0x[\da-f]+|\d+(?:\.\d+)?(?:e[+-]?\d+)?)(?:[dlnsuy]*(?:[kmgtp]b)?)$/i;
const WORD_END = /[\s;|&(){},<>]/;
const KEYWORD = /(?:if|while|for|foreach|do|switch|try|trap|function|filter|param|return|throw|exit|break|continue|class|enum|begin|process|end|clean|dynamicparam)(?![\w-])/iy;
const ASSIGNMENT = /(?:\?\?|[-+*/%])?=/y;
const OPERATOR = /\+(?!\+)|\*|\/|%|\.\.|,|\?\?|\?|:(?!:)|[-\u2013\u2014\u2015](?:[A-Za-z]+|(?![-\u2013\u2014\u2015]))/y;

// Results of these are true, false or a number.
const LOGICAL = /^(?:and|or|xor)$/;
const COMPARISON = /^(?:[ci]?(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch|contains|notcontains|in|notin|replace|split)|join|is|isnot|as|band|bor|bxor|shl|shr)$/;
const FILTERS = /^[ci]?(?:eq|ne|gt|ge|lt|le|like|notlike|match|notmatch)$/;
const PLAIN_TYPE = /^(?:system\.)?(?:s?byte|u?int(?:16|32|64)?|u?short|u?long|bigint|numerics\.biginteger|single|float|double|decimal|bool(?:ean)?|switch|guid|datetime|timespan|version|void)(?:\[\])*$/;
const PLAIN_MEMBER = /^(?:length|count|longlength|rank|contains|startswith|endswith|equals|indexof|indexofany|lastindexof|compareto|gethashcode|gettype|exists|isnullorempty|isnullorwhitespace|ismatch)$/;
const ADDS_TO_OBJECT = /^(?:add|addrange|append|appendline|appendformat|insert|push|enqueue|set_item)$/;

const OPTION = /^.([\p{L}_?][^\s:.[`]*)(:?)/u;
// The attribute that makes a function take the common parameters and no unknown ones.
const PARAMETER = /^(?:(?:system\.)?management\.automation\.)?parameter(?:attribute)?\(/;
const CMDLET_BINDING = /^(?:(?:system\.)?management\.automation\.)?cmdletbinding(?:attribute)?(?:\(|$)/;
const SWITCH = /(?:^|\.)switch(?:parameter)?$/;
// Each common parameter with its short name, and true when it takes no value.
const COMMON_PARAMETERS = [
  ['verbose', 'vb', true], ['debug', 'db', true], ['erroraction', 'ea', false], ['warningaction', 'wa', false],
  ['informationaction', 'infa', false], ['progressaction', 'proga', false], ['errorvariable', 'ev', false],
  ['warningvariable', 'wv', false], ['informationvariable', 'iv', false], ['outvariable', 'ov', false],
  ['outbuffer', 'ob', false], ['pipelinevariable', 'pv', false],
].map(([name, short, isSwitch]) => ({ parameter: null, isSwitch, names: [name, short] }));
const CHANGE_PARAMETERS = [['whatif', 'wi'], ['confirm', 'cf']].map((names) => ({ parameter: null, isSwitch: true, names }));

const RUNS_BLOCK = /^(?:start-(?:thread)?job|sajb|invoke-command|icm)$/;
export const POSIX_SHELLS = /^(?:sh|bash|dash|zsh|ksh)$/;
export const POWERSHELLS = /^(?:pwsh|powershell)$/;
const PREFIXES = /^(?:sudo|env|wsl|nohup)$/;
export const INLINE_CODE = [
  { names: /^(?:python|pypy)[\d.]*$|^py$/, code: /^-[A-Za-z]*c/, value: /^-[WX]$/, last: /^-m/ },
  { names: /^(?:node|nodejs|bun)$/, code: /^(?:-e|-p|-pe|--eval|--print)(?:$|=)/, value: /^(?:-[rC]|--(?:require|import|loader|conditions|input-type))$/ },
  { names: /^perl[\d.]*$/, code: /^-[A-Za-z0-9]*[eE]/, value: /^-I$/ },
  { names: /^ruby[\d.]*$/, code: /^-[A-Za-z0-9]*e/, value: /^-[ICErX]$/ },
  { names: /^php[\d.]*$/, code: /^-[A-Za-z]*[rBRE]/, value: /^-[cdz]$/, last: /^-[fFS]/ },
  { names: /^(?:rscript|osascript|lua[\d.]*)$/, code: /^-e/, value: /^-l$/ },
  { names: /^deno$/, code: /^eval$/ },
];
// The text that goes in does not come out of these.
const PRINTS_NOTHING = /^(?:write-(?:host|error|warning|verbose|debug|information|progress)|out-(?:null|file|host|default|printer)|(?:set|add|clear|remove|rename|move|copy|new|start|stop|import|test|measure|wait|push|pop|install|update|enable|disable|register|expand|compress)-(?!object$).*|get-(?:content|childitem|date|filehash|random|process|service|location|command|module|host|acl)|cat|gc|type|ls|dir|gci|cd|sl|mkdir|md|rm|del|ri|cp|copy|mv|move|sleep|measure|sc|ac|ni)$/;

const NOTHING = Object.freeze({ uses: [], list: false, literal: null, head: '' });

/** The dash of an option can be a long one, too. */
function withoutDash(text) {
  return DASHES.includes(text[0]) ? `-${text.slice(1)}` : text;
}

/** Text with the place in the script where each of its characters stands. */
class Text {
  constructor(value, places) {
    this.value = value;
    this.places = places;
  }

  at(index) {
    return this.places === null ? index : this.places[index] ?? (this.places.length === 0 ? 0 : this.places[this.places.length - 1] + 1);
  }

  /** The place behind the character in front of `index`. */
  end(index) {
    return index === 0 ? this.at(0) : this.at(index - 1) + 1;
  }
}

/** Reads one script. Every method leaves `index` behind what it read. */
class Reader {
  constructor(text, note) {
    this.source = text;
    this.text = text.value;
    this.index = 0;
    this.depth = 0;
    this.neverCloses = false;
    this.note = note;
  }

  peek(offset = 0) {
    return this.text[this.index + offset] ?? '';
  }

  match(pattern) {
    pattern.lastIndex = this.index;
    return pattern.exec(this.text);
  }

  unread() {
    this.note('shell-parser-unread', 'a string, a comment or a bracket in a PowerShell run script never closes; the script was only read in part');
  }

  tooDeep() {
    this.note('shell-parser-depth-limit', 'PowerShell reader nesting limit reached; the rest of the script was not analyzed');
    this.index = this.text.length;
  }

  /** Run `read` one level deeper. Text that is nested too deep ends the script. */
  nested(read) {
    if (this.depth >= MAX_NESTING) {
      this.tooDeep();
      return null;
    }
    this.depth += 1;
    const result = read();
    this.depth -= 1;
    return result;
  }

  skipSpace(lines = false) {
    for (;;) {
      const char = this.peek();
      if (char === '\n' ? lines : char !== '' && /\s/.test(char)) this.index += 1;
      else if (char === '`' && /^\r?\n/.test(this.text.slice(this.index + 1, this.index + 3))) this.index += this.peek(1) === '\r' ? 3 : 2;
      else if (char === '#') {
        const end = this.text.indexOf('\n', this.index);
        this.index = end === -1 ? this.text.length : end;
      } else if (char === '<' && this.peek(1) === '#') {
        const end = this.text.indexOf('#>', this.index + 2);
        if (end === -1) this.unread();
        this.index = end === -1 ? this.text.length : end + 2;
      } else return;
    }
  }

  /** True, and behind it, when the next thing past blank lines is `accept`. */
  ahead(accept) {
    const start = this.index;
    this.skipSpace(true);
    if (accept()) return true;
    this.index = start;
    return false;
  }

  statements(closer) {
    const list = [];
    for (;;) {
      this.skipSpace(true);
      const char = this.peek();
      if (char === '') {
        if (closer !== '') this.unread();
        return list;
      }
      if (char === closer) {
        this.index += 1;
        return list;
      }
      const start = this.index;
      if (char !== ';' && char !== ')' && char !== '}') {
        const statement = this.nested(() => this.statement());
        if (statement !== null) list.push(statement);
      }
      // A character that starts nothing is left out.
      if (this.index === start) this.index += 1;
    }
  }

  /** The statements between the bracket that comes next and its end. */
  group(open, close) {
    this.skipSpace(true);
    if (this.peek() !== open) return [];
    this.index += 1;
    return this.nested(() => this.statements(close)) ?? [];
  }

  block() {
    this.skipSpace(true);
    const node = { type: 'block', id: this.source.at(this.index), binding: null, parameters: [], body: [] };
    if (this.peek() !== '{') return node;
    this.index += 1;
    node.body = this.nested(() => this.statements('}')) ?? [];
    for (const statement of node.body) {
      if (statement.type === 'parameters') node.parameters.push(...statement.names);
      // `[CmdletBinding()][OutputType([string])]` reads as one type in front of another.
      for (let value = statement.pipelines?.[0]?.[0]?.value; value?.type === 'type' || value?.type === 'cast'; value = value.value) {
        if (CMDLET_BINDING.test(value.name)) node.binding = value.name;
      }
    }
    return node;
  }

  statement() {
    if (this.peek() === ':') {
      const label = this.match(/:\w+\s+/y);
      if (label !== null) this.index += label[0].length;
    }
    const keyword = this.match(KEYWORD)?.[0].toLowerCase();
    if (keyword === undefined) return this.chain();
    const start = this.index;
    this.index += keyword.length;
    const node = this.keyword(keyword, this.source.at(start));
    if (node !== null) return node;
    this.index = start;
    return this.chain();
  }

  keyword(keyword, id) {
    const next = (word) => () => {
      const found = this.match(/[A-Za-z]+/y)?.[0].toLowerCase() === word;
      if (found) this.index += word.length;
      return found;
    };
    this.skipSpace(keyword !== 'return' && keyword !== 'throw' && keyword !== 'exit' && keyword !== 'break' && keyword !== 'continue');
    if (keyword === 'if') {
      if (this.peek() !== '(') return null;
      const branches = [{ condition: this.group('(', ')'), block: this.block() }];
      while (this.ahead(next('elseif'))) branches.push({ condition: this.group('(', ')'), block: this.block() });
      if (this.ahead(next('else'))) branches.push({ condition: [], block: this.block() });
      return { type: 'if', branches };
    }
    if (keyword === 'while' || keyword === 'for') {
      if (this.peek() !== '(') return null;
      return { type: 'loop', id, condition: this.group('(', ')'), block: this.block() };
    }
    if (keyword === 'do') {
      const block = this.block();
      const ends = this.ahead(next('while')) || this.ahead(next('until'));
      return { type: 'loop', id, condition: ends ? this.group('(', ')') : [], block };
    }
    if (keyword === 'foreach') {
      if (this.peek() !== '(') return null;
      this.index += 1;
      this.skipSpace(true);
      const target = this.operand();
      this.skipSpace(true);
      if (/^in$/i.test(this.text.slice(this.index, this.index + 2))) this.index += 2;
      return { type: 'loop', id, target, condition: this.nested(() => this.statements(')')) ?? [], block: this.block() };
    }
    if (keyword === 'switch') {
      for (let flag = this.match(/-\w+\s*/y); flag !== null; flag = this.match(/-\w+\s*/y)) this.index += flag[0].length;
      const value = this.peek() === '(' ? this.group('(', ')') : [this.word()];
      return { type: 'switch', value, clauses: this.clauses() };
    }
    if (keyword === 'try') {
      const blocks = [this.block()];
      while (this.ahead(next('catch'))) {
        this.skipSpace(true);
        while (this.peek() === '[' || this.peek() === ',') {
          if (this.peek() === ',') this.index += 1;
          else this.typeName();
          this.skipSpace(true);
        }
        blocks.push(this.block());
      }
      if (this.ahead(next('finally'))) blocks.push(this.block());
      return { type: 'branches', blocks };
    }
    if (keyword === 'trap') {
      if (this.peek() === '[') this.typeName();
      return { type: 'branches', blocks: [this.block()] };
    }
    if (keyword === 'function' || keyword === 'filter') {
      const name = this.match(/[^\s(){};|]+/y)?.[0] ?? '';
      this.index += name.length;
      this.skipSpace(true);
      const parameters = this.peek() === '(' ? this.parameters() : [];
      const block = this.block();
      block.parameters.push(...parameters);
      return { type: 'function', name: name.toLowerCase().replace(/^(?:script|global|local|private):/, ''), block };
    }
    if (keyword === 'param') return this.peek() === '(' ? { type: 'parameters', names: this.parameters() } : null;
    if (/^(?:begin|process|end|clean|dynamicparam)$/.test(keyword)) return this.peek() === '{' ? { type: 'inline', block: this.block() } : null;
    if (keyword === 'class' || keyword === 'enum') {
      const head = this.match(/[^{;\n]*/y)[0];
      this.index += head.length;
      return { type: 'branches', blocks: [this.block()] };
    }
    if (/[\n;})]/.test(this.peek()) || this.peek() === '') return { type: 'chain', pipelines: [] };
    const value = this.chain();
    return keyword === 'return' ? value : { type: 'silent', keyword, value };
  }

  clauses() {
    this.skipSpace(true);
    const clauses = [];
    if (this.peek() !== '{') return clauses;
    this.index += 1;
    this.nested(() => {
      for (;;) {
        this.skipSpace(true);
        const char = this.peek();
        if (char === '') return this.unread();
        if (char === '}') {
          this.index += 1;
          return undefined;
        }
        const start = this.index;
        const test = char === ';' ? null : this.word();
        this.skipSpace(true);
        if (this.peek() === '{') clauses.push({ test, block: this.block() });
        else if (this.index === start) this.index += 1;
      }
    });
    return clauses;
  }

  parameters() {
    const names = [];
    let types = [];
    this.index += 1;
    this.nested(() => {
      for (;;) {
        this.skipSpace(true);
        const char = this.peek();
        if (char === '') return this.unread();
        if (char === ')') {
          this.index += 1;
          return undefined;
        }
        if (char === '[') types.push(this.typeName());
        else if (char === '$') {
          const variable = this.variable();
          if (variable === null) this.index += 1;
          else {
            names.push({ ...variable, types, preset: null });
            types = [];
          }
        } else if (char === '=') {
          this.index += 1;
          const preset = this.expression(true);
          if (names.length > 0) names[names.length - 1].preset = preset;
        } else this.index += 1;
      }
    });
    return names;
  }

  /** Pipelines joined by `&&` and `||`. */
  chain() {
    const pipelines = [];
    for (;;) {
      pipelines.push(this.pipeline());
      this.skipSpace();
      const operator = this.text.slice(this.index, this.index + 2);
      if (operator !== '&&' && operator !== '||') break;
      this.index += 2;
      this.skipSpace(true);
    }
    // A lone "&" sends it to the background.
    if (this.peek() === '&') this.index += 1;
    return { type: 'chain', pipelines };
  }

  pipeline() {
    const elements = [];
    const pipe = () => {
      if (this.peek() !== '|' || this.peek(1) === '|') return false;
      this.index += 1;
      return true;
    };
    do {
      this.skipSpace(true);
      const element = this.element();
      if (element === null) break;
      elements.push(element);
    } while (this.ahead(pipe));
    return elements;
  }

  /** One command or one expression of a pipeline. */
  element() {
    const char = this.peek();
    if (char === '' || /[;)}|]/.test(char)) return null;
    if (char === '&' || (char === '.' && /[\s$({]/.test(this.peek(1)) || char === '.' && this.isQuote(this.peek(1)))) {
      if (char === '&' && this.peek(1) === '&') return null;
      this.index += 1;
      this.skipSpace();
      return this.command(char);
    }
    const word = /\d/.test(char) ? this.match(/[^\s;|&(){}\],<>=+*/%]+/y)[0] : '';
    const isExpression = /[$([{!+,]/.test(char) || this.isQuote(char) || (char === '@' && !/\w/.test(this.peek(1))) || DASHES.includes(char) || (word !== '' && (NUMBER.test(word) || /^\d+\.\./.test(word)));
    if (!isExpression) return this.command('');
    const value = this.expression();
    this.skipSpace();
    const redirections = this.redirections();
    return { type: 'value', value, redirections };
  }

  isQuote(char) {
    return char !== '' && (SINGLE_QUOTES.includes(char) || DOUBLE_QUOTES.includes(char));
  }

  redirections() {
    const targets = [];
    for (;;) {
      this.skipSpace();
      const found = this.match(/(?:[\d*]?>>?(?:&\d)?|<(?!#))/y);
      if (found === null) return targets;
      this.index += found[0].length;
      if (found[0].includes('&')) continue;
      this.skipSpace();
      const start = this.index;
      const target = this.word();
      if (this.index === start) return targets;
      targets.push(target);
    }
  }

  command(called) {
    const node = { type: 'command', called, name: this.word(), args: [], continued: new Set(), redirections: [] };
    let afterComma = false;
    for (;;) {
      this.skipSpace();
      node.redirections.push(...this.redirections());
      const char = this.peek();
      if (char === '' || /[\n;|&)}]/.test(char)) return node;
      if (/--%(?=\s)/y.test(this.text.slice(this.index, this.index + 4))) {
        // The rest of the line goes to the program as it is.
        for (let quoted = false; ; this.index += 1) {
          const at = this.peek();
          if (at === '' || at === '\n' || (!quoted && (at === '|' || (at === '&' && this.peek(1) === '&')))) break;
          if (at === '"') quoted = !quoted;
        }
        return node;
      }
      const start = this.index;
      if (char === ',') {
        this.index += 1;
        this.skipSpace(true);
        afterComma = node.args.length > 0;
      } else {
        // `a, b` is one argument, a list.
        if (afterComma) node.continued.add(node.args.length);
        afterComma = false;
        node.args.push(this.word());
      }
      if (this.index === start) this.index += 1;
    }
  }

  /** One argument or command name: text, strings and variables in a row. */
  word() {
    const start = this.index;
    const parts = [];
    let plain = null;
    const add = (char) => {
      if (plain === null) parts.push(plain = { type: 'text', text: new Text('', []), chars: [] });
      plain.chars.push(char);
      plain.text.places.push(this.source.at(this.index));
    };
    while (this.index < this.text.length) {
      const char = this.peek();
      if (char === '`') {
        if (this.peek(1) === '' || /\s/.test(this.peek(1))) break;
        this.index += 1;
        add(this.peek());
        this.index += 1;
        continue;
      }
      // `-Name:(...)` holds a value, too.
      const isFirst = parts.length === 0 || (char !== '$' && parts.length === 1 && plain !== null && plain.chars.length < 64 && /^.[A-Za-z_]\w*:$/.test(plain.chars.join('')) && DASHES.includes(plain.chars[0]));
      const opens = isFirst && /[({]/.test(char);
      const isValue = opens || this.isQuote(char) || char === '$' || (char === '@' && isFirst && (/[({]/.test(this.peek(1)) || this.isQuote(this.peek(1))));
      if (isValue) {
        const before = this.index;
        const value = this.primary(true);
        if (value !== null) {
          parts.push(value);
          plain = null;
          if (value.type === 'block' || opens) break;
          continue;
        }
        this.index = before;
      } else if (WORD_END.test(char)) break;
      add(char);
      this.index += 1;
    }
    for (const part of parts) if (part.chars !== undefined) part.text.value = part.chars.join('');
    return parts.length === 1 && parts[0].type !== 'text' ? parts[0] : { type: 'word', parts, start: this.source.at(start) };
  }

  /** Operands and operators in a row. How strongly each one binds is left to the walk. */
  expression(oneValue = false) {
    const items = [];
    let choices = 0;
    for (;;) {
      this.skipSpace(items.length > 0);
      const operand = this.nested(() => this.operand());
      items.push(operand);
      this.skipSpace();
      const assignment = this.match(ASSIGNMENT);
      if (assignment !== null) {
        this.index += assignment[0].length;
        this.skipSpace(true);
        const value = this.nested(() => this.statement());
        return { type: 'assignment', targets: items.filter((item) => typeof item !== 'string'), replaces: assignment[0] === '=', value };
      }
      const operator = this.match(OPERATOR)?.[0].toLowerCase();
      if (operator === undefined || (operator === ',' && oneValue) || (operator === ':' && choices === 0)) break;
      if (operator === '?') choices += 1;
      if (operator === ':') choices -= 1;
      items.push(DASHES.includes(operator[0]) ? operator.slice(1) || '-' : operator);
      this.index += operator.length;
    }
    return items.length === 1 ? items[0] : { type: 'operators', items };
  }

  operand() {
    const char = this.peek();
    if (char === '!' || char === ',' || (char === '+' && this.peek(1) !== '+')) {
      this.index += 1;
      this.skipSpace();
      return { type: 'unary', operator: char, value: this.nested(() => this.operand()) };
    }
    if (char !== '' && DASHES.includes(char) || char === '+') {
      const operator = this.match(/.(?:[A-Za-z]+|[-+])?/y)[0].slice(1).toLowerCase();
      this.index += operator.length + 1;
      this.skipSpace();
      return { type: 'unary', operator, value: this.nested(() => this.operand()) };
    }
    if (char === '[') {
      const name = this.typeName();
      if (this.text.startsWith('::', this.index)) return this.members({ type: 'type', name });
      const cast = () => this.peek() !== '' && (/[$@([{\d+!]/.test(this.peek()) || this.isQuote(this.peek()) || DASHES.includes(this.peek()));
      const start = this.index;
      this.skipSpace();
      if (!cast()) {
        this.index = start;
        return { type: 'type', name };
      }
      return { type: 'cast', name, value: this.nested(() => this.operand()) };
    }
    const value = this.primary();
    if (value !== null) return value;
    const word = this.match(/[\w.]+/y)?.[0] ?? '';
    this.index += word.length;
    return { type: 'none' };
  }

  /** The name of a type or an attribute. Only `[Alias('a')]` keeps its strings. */
  typeName() {
    let depth = 0;
    const chars = [];
    while (this.index < this.text.length) {
      const char = this.peek();
      if (this.isQuote(char)) {
        const { text } = this.string();
        chars.push("'", /^\[alias/i.test(chars.slice(0, 6).join('')) ? text.value.replace(/'/g, '') : '', "'");
        continue;
      }
      // A quote in a comment opens nothing.
      if (char === '#' ? /[\s({;,]/.test(this.peek(-1)) : char === '<' && this.peek(1) === '#') {
        this.skipSpace(true);
        continue;
      }
      this.index += 1;
      if (char === '[') depth += 1;
      else if (char === ']') {
        depth -= 1;
        if (depth === 0) return chars.join('').slice(1).toLowerCase();
      }
      if (!/\s/.test(char)) chars.push(char);
    }
    this.unread();
    return '';
  }

  /** A variable, a string, or something in brackets, with what follows it. */
  primary(isArgument = false) {
    const char = this.peek();
    const start = this.index;
    let value = null;
    if (char === '$' && this.peek(1) === '(') {
      this.index += 1;
      value = { type: 'group', body: this.group('(', ')') };
    } else if (char === '$') value = this.variable();
    else if (char === '(') value = { type: 'group', body: this.group('(', ')') };
    else if (char === '{') value = this.block();
    else if (char === '@' && this.peek(1) === '(') {
      this.index += 1;
      value = { type: 'group', body: this.group('(', ')'), list: true };
    } else if (char === '@' && this.peek(1) === '{') {
      this.index += 1;
      value = { type: 'hash', ...this.pairs() };
    } else if (char === '@' && this.isQuote(this.peek(1)) && /^[^\S\n]*(?:\n|$)/.test(this.text.slice(start + 2, start + 200))) value = this.hereString();
    else if (this.isQuote(char)) value = this.string();
    if (value === null) this.index = start;
    return value === null ? null : this.members(value, isArgument);
  }

  variable() {
    const braced = this.peek(1) === '{';
    if (braced && this.neverCloses) return null;
    const found = this.match(VARIABLE);
    // Without a closing brace here there is none for a later "${" either.
    if (found === null && braced) this.neverCloses = true;
    if (found === null) return null;
    const start = this.index;
    this.index += found[0].length;
    return { type: 'variable', name: (found[1] ?? found[2]).replace(/`([^])/g, '$1'), start: this.source.at(start), end: this.source.end(this.index) };
  }

  members(value, isArgument = false) {
    let result = value;
    for (let count = 0; ; count += 1) {
      const access = this.match(/(?:\?\.|\.|::)(?=[\p{L}_$'"({\n])|\?\[|\[/uy)?.[0];
      if (access === undefined) return result;
      // The dot behind an argument belongs to its text: `Write-Host Deploying $version.`
      if (isArgument && /[.:]/.test(access) && this.peek(access.length) === '\n') return result;
      if (count === MAX_MEMBERS) {
        this.tooDeep();
        return result;
      }
      if (access.endsWith('[')) {
        // Behind a type name or a block, a bracket starts something else.
        if (result.type === 'type' || result.type === 'block') return result;
        this.index += access.length;
        const index = this.nested(() => this.statements(']')) ?? [];
        result = { type: 'index', value: result, index };
        continue;
      }
      if (access === '.' && result.type === 'type') return result;
      this.index += access.length;
      this.skipSpace(true);
      const name = this.match(/[\p{L}\p{N}_]+/uy)?.[0];
      let member = null;
      if (name === undefined) member = this.isQuote(this.peek()) ? this.string() : this.peek() === '$' ? this.variable() : null;
      else this.index += name.length;
      const node = { type: 'member', value: result, name: name?.toLowerCase() ?? null, member, args: null };
      if (this.peek() === '(') node.args = this.group('(', ')');
      else if (this.peek() === '{' && /^(?:foreach|where)$/.test(node.name ?? '')) node.args = [this.block()];
      result = node;
    }
  }

  /** The values of `@{ Name = value }`, and `keys` with their names when each one is fixed text. */
  pairs() {
    this.index += 1;
    const values = [];
    const keys = [];
    const known = new Set();
    let key = null;
    let isClear = true;
    this.nested(() => {
      for (;;) {
        this.skipSpace(true);
        const char = this.peek();
        if (char === '') return this.unread();
        if (char === '}') {
          this.index += 1;
          return undefined;
        }
        const start = this.index;
        if (char === '=') {
          this.index += 1;
          this.skipSpace(true);
          const value = this.statement();
          if (key === null || value === null || known.has(key)) isClear = false;
          known.add(key);
          if (value !== null) {
            values.push(value);
            keys.push(key);
          }
          key = null;
        } else if (char !== ';') {
          const name = this.match(/[\p{L}\p{N}_-]+/uy)?.[0];
          if (key !== null) isClear = false;
          if (name !== undefined) {
            this.index += name.length;
            key = name.toLowerCase();
          } else {
            const word = this.word();
            if (word.type === 'string' && word.values.length === 0) key = word.text.value.toLowerCase();
            else isClear = false;
            values.push(word);
            keys.push(null);
          }
        }
        if (this.index === start) this.index += 1;
      }
    });
    return { body: values, keys: isClear ? keys : null };
  }

  hereString() {
    const isLiteral = SINGLE_QUOTES.includes(this.peek(1));
    const newline = this.text.indexOf('\n', this.index);
    const start = newline === -1 ? this.text.length : newline + 1;
    const end = isLiteral ? /^['\u2018-\u201b]@/gm : /^["\u201c-\u201e]@/gm;
    end.lastIndex = start;
    const close = end.exec(this.text);
    if (close === null) this.unread();
    this.index = start;
    const stop = close === null ? this.text.length : close.index;
    const node = this.stringBody(isLiteral, stop, true);
    this.index = close === null ? this.text.length : stop + 2;
    return node;
  }

  string() {
    const isLiteral = SINGLE_QUOTES.includes(this.peek());
    this.index += 1;
    return this.stringBody(isLiteral, this.text.length, false);
  }

  /**
   * The text of a string and the values in it. A value stands as "0" in the
   * text, so that the text can still be read as a script.
   */
  stringBody(isLiteral, stop, isHere) {
    const quotes = isLiteral ? SINGLE_QUOTES : DOUBLE_QUOTES;
    const chars = [];
    const places = [];
    const values = [];
    let head = null;
    const add = (char, index) => {
      chars.push(char);
      places.push(this.source.at(index));
    };
    const done = () => ({ type: 'string', text: new Text(chars.join(''), places), values, head: head ?? chars.length });
    while (this.index < stop) {
      const char = this.peek();
      if (!isHere && quotes.includes(char)) {
        const next = this.peek(1);
        if (next === '' || !quotes.includes(next)) {
          this.index += 1;
          return done();
        }
        add(next, this.index);
        this.index += 2;
      } else if (!isLiteral && char === '`') {
        const next = this.peek(1);
        if (next !== '') add(next === 'n' ? '\n' : next === 't' ? '\t' : next, this.index + 1);
        this.index += 2;
      } else if (!isLiteral && char === '$') {
        const at = this.index;
        let value;
        if (this.peek(1) === '(') {
          this.index += 1;
          value = { type: 'group', body: this.group('(', ')') };
        } else value = this.variable();
        if (value === null) {
          add(char, at);
          this.index = at + 1;
        } else {
          head ??= chars.length;
          values.push(value);
          add('0', at);
        }
      } else {
        add(char, this.index);
        this.index += 1;
      }
    }
    if (!isHere) this.unread();
    return done();
  }
}

// With more names every parameter gets the whole table.
const MAX_TABLE_KEYS = 100;

/** Put values together. Each untrusted name counts once. */
function join(values, more = {}) {
  let uses = [];
  let list = false;
  for (const value of values) {
    if (value === null || value === undefined) continue;
    list ||= value.list;
    if (value.uses.length === 0) continue;
    if (uses.length === 0) uses = value.uses;
    else if (uses !== value.uses) {
      const known = new Set(uses.map((use) => use.sourceEnv));
      const fresh = value.uses.filter((use) => !known.has(use.sourceEnv));
      if (fresh.length > 0) uses = [...uses, ...fresh];
    }
  }
  return uses.length === 0 && !list && Object.keys(more).length === 0 ? NOTHING : { ...NOTHING, uses, list, ...more };
}

/** The variables that code can see. A branch keeps its own changes until it is joined. */
class Scope {
  constructor(outer, { isFunction = false, onlyEnv = false } = {}) {
    this.outer = outer;
    this.isFunction = isFunction;
    this.onlyEnv = onlyEnv;
    this.names = new Map();
  }

  get(name) {
    for (let scope = this; scope !== null; scope = scope.outer) {
      const found = scope.names.get(name);
      if (found !== undefined) return found;
      if (scope.onlyEnv && !name.startsWith('env:')) return undefined;
    }
    return undefined;
  }
}

function variableKey(name) {
  return name.toLowerCase().replace(/^(?:script|global|local|private|using|variable):/, '');
}

function bare(name) {
  return name.toLowerCase().replace(/^.*[\\/]/, '').replace(/\.exe$/, '');
}

/** True for a value that cannot be a list. */
function isOneText(node) {
  return node?.type === 'string' || (node?.type === 'variable' && /^env:/i.test(node.name));
}

/** Walks the tree in the order in which it runs. */
class Walk {
  constructor(budget, note) {
    this.budget = budget;
    this.note = note;
    this.events = new Map();
    this.functions = new Map();
    // What a later pass of a loop, or a later call, can bring to an earlier line.
    this.later = new Map();
    this.loops = new Map();
    this.seen = new Map();
    // What a function changes outside of itself, by its block.
    this.effects = new Map();
    this.inside = null;
    this.changed = false;
    this.scripts = new Map();
    this.running = new Set();
    this.blocks = new Map();
    this.shapes = new Map();
    this.missing = new Set();
    // Variables that something reads or changes, and those that a call gets as `@name`.
    this.touched = new Set();
    this.splatted = new Set();
    this.nesting = 0;
    this.skipDepth = 0;
    this.endStack = [];
    this.functionDepth = 0;
  }

  charge(amount = 1) {
    if (this.budget.remaining < amount) {
      this.budget.remaining = 0;
      this.note('shell-parser-work-limit', 'PowerShell reader work limit reached; later script text was not analyzed');
      return false;
    }
    this.budget.remaining -= amount;
    return true;
  }

  report(value, kind, consumer) {
    for (const use of value.uses) {
      const key = `${use.start}|${use.sourceEnv}`;
      if (!this.events.has(key)) this.events.set(key, { ...use, kind, consumer });
    }
    return value.uses.length > 0;
  }

  /** Keep what is known for the next pass. */
  remember(key, value, known = this.later) {
    const old = known.get(key);
    const all = join([old, value]);
    if (all.uses.length === (old?.uses.length ?? 0)) return;
    known.set(key, all);
    this.changed = true;
  }

  bind(scope, name, value, target = null) {
    scope.names.set(name, { value, target });
  }

  read(scope, node) {
    const key = variableKey(node.name);
    const found = scope.get(key);
    if (found === undefined) {
      // A function can use a block that is assigned behind it.
      const block = this.blocks.get(key);
      if (block === undefined) this.missing.add(`$${key}`);
      return block ?? NOTHING;
    }
    if (found.target === null || found.value.uses.length === 0) return found.value;
    if (!this.charge(found.value.uses.length)) return NOTHING;
    const { target } = found;
    return {
      ...found.value,
      head: '',
      uses: found.value.uses.map((use) => {
        const { sourceEnv } = use;
        return target.source === true
          ? { ...use, variableName: sourceEnv, start: node.start, end: node.end, copied: false, copyName: null, copyStart: null, copyEnd: null }
          : { ...use, variableName: target.name, start: node.start, end: node.end, copied: true, copyName: target.name, copyStart: target.start, copyEnd: target.end };
      }),
    };
  }

  /** Code that uses an object can change what is in it, also under another name. */
  touch({ name }) {
    const key = variableKey(name);
    if (this.touched.has(key)) return;
    this.touched.add(key);
    // A splat above can be in a loop or a function.
    if (this.splatted.has(key)) this.changed = true;
  }

  assign(scope, target, value, replaces) {
    if (target === null || target === undefined) return;
    if (target.type === 'cast') {
      this.assign(scope, target.value, PLAIN_TYPE.test(target.name) ? NOTHING : value, replaces);
    } else if (target.type === 'variable') {
      const key = variableKey(target.name);
      const old = replaces ? null : scope.get(key)?.value;
      const next = replaces ? value : join([old, value]);
      const isWide = /^(?:script|global):/i.test(target.name) || key.startsWith('env:');
      this.bind(scope, key, next, target);
      if (value.block !== undefined) {
        this.blocks.set(key, value);
        if (this.missing.delete(`$${key}`)) this.changed = true;
      }
      if (isWide) this.widen(scope, key, next, target);
    } else if (target.type === 'member' || target.type === 'index') {
      // The object holds the new value next to its old ones.
      let holder = target;
      while (holder.type === 'member' || holder.type === 'index') holder = holder.value;
      if (target.type === 'index') this.body(target.index, scope);
      this.addTo(scope, holder, value);
    } else if (target.type === 'group') {
      for (const statement of target.body) for (const pipeline of statement.pipelines ?? []) for (const element of pipeline) if (element.type === 'value') this.assign(scope, element.value, value, replaces);
    } else if (target.type === 'operators') {
      for (const item of target.items) if (typeof item !== 'string') this.assign(scope, item, value, replaces);
    }
  }

  /** An object is the same one in every scope that can see it. */
  addTo(scope, holder, value) {
    if (holder.type !== 'variable') return;
    this.touch(holder);
    if (value.uses.length === 0) return;
    const key = variableKey(holder.name);
    this.bind(scope, key, join([scope.get(key)?.value, value]), holder);
    this.widen(scope, key, value, holder);
  }

  /** Text that reaches a variable outside of the block that writes it. */
  widen(scope, key, value, target) {
    if (value.uses.length === 0) return;
    // A function changes nothing before it is called.
    for (let at = scope; !at.isFunction && at.outer !== null; ) {
      at = at.outer;
      if (!this.charge()) return;
      const isLast = at.outer === null || at.outer.onlyEnv || at.onlyEnv;
      if (isLast || at.names.has(key)) this.bind(at, key, join([at.names.get(key)?.value, value]), target);
      if (isLast) break;
    }
    if (this.inside === null) return;
    if (!this.effects.has(this.inside)) this.effects.set(this.inside, new Map());
    this.remember(key, value, this.effects.get(this.inside));
  }

  /** Run `run` with the knowledge that it can be skipped. */
  uncertain(run) {
    this.skipDepth += 1;
    try {
      return run();
    } finally {
      this.skipDepth -= 1;
    }
  }

  /** Run code that may be skipped, and join what it leaves behind. */
  branch(scope, run) {
    const inner = new Scope(scope);
    const result = this.uncertain(() => run(inner));
    this.merge(scope, inner);
    return result;
  }

  merge(scope, inner) {
    if (!this.charge(inner.names.size)) return;
    for (const [name, { value, target }] of inner.names) {
      if (name === '_' || name === 'input' || name === 'args') continue;
      const old = scope.get(name);
      if (value.uses.length === 0 && old !== undefined && old.value.uses.length > 0) continue;
      const all = join([value, old?.value], { literal: value.literal ?? old?.value.literal ?? null });
      scope.names.set(name, { value: all, target: value.uses.length > 0 ? target : old?.target ?? target });
    }
  }

  body(statements, scope) {
    const frame = { ended: false, functionDepth: this.functionDepth };
    this.endStack.push(frame);
    try {
      const results = [];
      for (const statement of statements) {
        if (!this.charge()) break;
        const value = this.statement(statement, scope);
        if (value.uses.length > 0 || statements.length === 1) results.push(value);
      }
      return results.length === 1 ? results[0] : join(results);
    } finally {
      this.endStack.pop();
      const parent = this.endStack.at(-1);
      if (frame.ended && parent?.functionDepth === frame.functionDepth) parent.ended = true;
    }
  }

  /** Run a block with its own `$_`, `$input` and arguments. */
  block(node, scope, { input = null, args = null, given = null, rest = null, child = false, isFunction = false, sure = false } = {}) {
    const run = (inner) => {
      if (input !== null) {
        this.bind(inner, '_', input);
        this.bind(inner, 'psitem', input);
        this.bind(inner, 'input', input);
      }
      if (args !== null) {
        this.bind(inner, 'args', args);
        if (given !== null) this.bind(inner, 'psboundparameters', join([...given.values(), rest]));
        for (const parameter of node.parameters) {
          const key = variableKey(parameter.name);
          const value = given === null ? args : given.get(key) ?? rest ?? NOTHING;
          const usesPreset = isFunction ? !this.shape(node).presets.has(key) : !given?.has(key);
          this.bind(inner, key, this.typed(parameter, usesPreset ? join([value, this.value(parameter.preset, inner)]) : value), parameter);
        }
      }
      return this.body(node.body, inner);
    };
    const execute = () => {
      if (sure) return run(scope);
      // Changes in a function or behind "&" end with it.
      return child || isFunction ? run(new Scope(scope, { isFunction })) : this.branch(scope, run);
    };
    if (!isFunction) return execute();
    this.functionDepth += 1;
    try {
      return execute();
    } finally {
      this.functionDepth -= 1;
    }
  }

  /** `[int]$count` holds a number, whatever it gets, and text cannot become a `[scriptblock]`. */
  typed(parameter, value) {
    return parameter.types.some((type) => PLAIN_TYPE.test(type) || /(?:^|\.)scriptblock$/.test(type)) ? NOTHING : value;
  }

  /** What a call has to know about the parameters of a block. */
  shape(block) {
    const known = this.shapes.get(block);
    if (known !== undefined) return known;
    const { parameters } = block;
    const all = parameters.map((parameter) => ({
      parameter,
      isSwitch: parameter.types.some((type) => SWITCH.test(type)),
      names: [variableKey(parameter.name), ...parameter.types.filter((type) => /^alias\(/.test(type)).flatMap((type) => [...type.matchAll(/'([^']+)'/g)].map((match) => match[1]))],
    }));
    const attributes = parameters.map((parameter) => parameter.types.filter((type) => PARAMETER.test(type)));
    const texts = attributes.flat();
    const isAdvanced = block.binding !== null || texts.length > 0;
    // The parameters that take arguments without a name, in order. Null when that is not known.
    const isRest = attributes.map((list) => list.some((text) => /[(,]valuefromremainingarguments(?:=\$true)?[,)]/.test(text)));
    // It gets what is left over, whatever its position says.
    const rest = isRest.filter(Boolean).length === 1 ? all[isRest.indexOf(true)] : null;
    let order = all.filter((entry) => !entry.isSwitch && entry !== rest);
    if (texts.some((text) => /parametersetname/.test(text) || (rest === null && /remaining/.test(text)))) order = null;
    else if (texts.some((text) => /[(,]position=/.test(text))) {
      const places = attributes.map((list) => /[(,]position=(\d+)[,)]/.exec(list.join(''))?.[1] ?? null);
      const isClear = attributes.every((list, index) => (places[index] !== null) === /[(,]position=/.test(list.join('')));
      const placed = all.map((entry, index) => ({ entry, place: Number(places[index] ?? -1) })).filter(({ entry, place }) => place >= 0 && entry !== rest);
      const isUnique = new Set(placed.map(({ place }) => place)).size === placed.length;
      order = isClear && isUnique ? placed.sort((left, right) => left.place - right.place).map(({ entry }) => entry) : null;
    }
    const shape = {
      all,
      tables: new Map(),
      isAdvanced,
      order,
      rest: order === null ? null : rest,
      common: !isAdvanced ? [] : [...COMMON_PARAMETERS, ...(/shouldprocess/.test(block.binding ?? '') ? CHANGE_PARAMETERS : [])],
      piped: parameters.filter((parameter, index) => attributes[index].some((text) => /valuefrompipeline/.test(text))),
      found: new Map(),
      // Parameters with a default value that no call has used yet.
      presets: new Set(parameters.filter(({ preset }) => preset !== null).map(({ name }) => variableKey(name))),
    };
    this.shapes.set(block, shape);
    return shape;
  }

  /** The parameter that `-name` means: null when there is none, undefined when it is not clear. */
  named(shape, name) {
    if (shape.found.has(name)) return shape.found.get(name);
    const { all, common } = shape;
    let found = null;
    for (const [list, fits] of [[all, (other) => other === name], [common, (other) => other === name], [all, (other) => other.startsWith(name)], [common, (other) => other.startsWith(name)]]) {
      const fitting = list.filter(({ names }) => names.some(fits));
      if (fitting.length === 0) continue;
      found = fitting.length === 1 ? fitting[0] : undefined;
      break;
    }
    shape.found.set(name, found);
    return found;
  }

  /** The parameters that the names of a table mean, each with the sources of its values. Null when that is not clear. */
  placesOf(shape, entries) {
    if (shape.tables.has(entries)) return shape.tables.get(entries);
    let places = this.charge(entries.size) ? new Map() : null;
    for (const [name, { uses }] of entries) {
      if (places === null) break;
      const found = this.named(shape, name);
      if (found === undefined || (found === null && shape.isAdvanced)) places = null;
      else {
        if (!places.has(found)) places.set(found, new Set());
        for (const { sourceEnv } of uses) places.get(found).add(sourceEnv);
      }
    }
    shape.tables.set(entries, places);
    return places;
  }

  /**
   * Which parameter gets which argument, as PowerShell binds them: first the
   * named ones, then the others in order. When that is not clear, `rest` is
   * what every parameter may get.
   */
  hand(block, nodes, values, continued, input = null) {
    const shape = this.shape(block);
    const given = new Map();
    const give = ({ name }, value) => {
      const key = variableKey(name);
      given.set(key, join([given.get(key), value]));
    };
    const items = [];
    for (const [index, value] of values.entries()) {
      const node = nodes[index];
      const text = node?.type === 'word' && node.parts[0]?.type === 'text' ? node.parts[0].text.value : '';
      if (continued.has(index) && items.length > 0) items[items.length - 1].value = join([items[items.length - 1].value, value], { list: true });
      else items.push({ text, value, isGlued: node?.parts?.length > 1 });
    }
    const all = () => {
      const everything = join([...values, input]);
      return { given: new Map(), args: everything, rest: everything };
    };
    if (items.some(({ text, value }) => /^@\w/.test(text) && !value.entries)) return all();
    const others = [];
    const loose = [];
    const taken = new Set();
    let onlyValues = false;
    for (let index = 0; index < items.length; index += 1) {
      const { text, value, isGlued } = items[index];
      if (/^@\w/.test(text)) {
        // `@name` with the pairs of a table gives each one by its name.
        const places = this.placesOf(shape, value.entries);
        if (places === null) return all();
        for (const [found, names] of places) {
          const held = names.size === 0 ? NOTHING : { ...NOTHING, uses: value.uses.filter(({ sourceEnv }) => names.has(sourceEnv)) };
          // An unknown one goes to $args alone.
          if (found === null) loose.push(held);
          else {
            taken.add(found);
            if (found.parameter !== null) give(found.parameter, held);
          }
        }
        continue;
      }
      if (!onlyValues && text === '--' && !isGlued) {
        onlyValues = true;
        continue;
      }
      const option = DASHES.includes(text[0] ?? ' ') ? OPTION.exec(text) : null;
      if (option === null || (onlyValues && option[0].length === text.length && option[2] === '' && !isGlued)) {
        others.push({ value, isOption: false });
        continue;
      }
      const hasColon = option[2] === ':';
      const isWhole = option[0].length === text.length && !isGlued;
      // PowerShell splits these in two.
      if (onlyValues || (!hasColon && !isWhole)) return all();
      const found = this.named(shape, option[1].toLowerCase());
      if (found === undefined || (found === null && shape.isAdvanced && (shape.rest === null || hasColon))) return all();
      if (found === null) {
        others.push({ value, isOption: true });
        continue;
      }
      taken.add(found);
      let held = isWhole ? NOTHING : value;
      if (isWhole && (hasColon || !found.isSwitch) && index + 1 < items.length) {
        index += 1;
        if ((hasColon && DASHES.includes(items[index].text[0] ?? ' ')) || items[index].text === '--') return all();
        held = items[index].value;
      }
      if (found.parameter !== null) give(found.parameter, held);
    }
    // An option that the function does not know goes to $args, or to its parameter for the rest, with what follows it.
    const free = [];
    const args = loose;
    for (let index = 0; index < others.length; index += 1) {
      if (!others[index].isOption) free.push(others[index].value);
      else {
        args.push(others[index].value);
        if (others[index + 1]?.isOption === false) {
          index += 1;
          args.push(others[index].value);
        }
      }
    }
    if (free.length > 0 && shape.order === null) return all();
    let next = 0;
    for (const entry of shape.order ?? []) {
      if (next === free.length) break;
      if (taken.has(entry)) continue;
      give(entry.parameter, free[next]);
      next += 1;
    }
    if (input !== null) for (const parameter of shape.piped) give(parameter, input);
    const left = [...args, ...free.slice(next)];
    if (shape.rest === null) return { given, args: join(left), rest: null };
    if (left.length > 0) give(shape.rest.parameter, join(left, { list: true }));
    return { given, args: NOTHING, rest: null };
  }

  /** `.Invoke(a, b)` goes by the order alone. */
  handInOrder(block, values) {
    const given = new Map();
    for (const [index, { name }] of block.parameters.entries()) {
      if (index === values.length) break;
      given.set(variableKey(name), values[index]);
    }
    return { given, args: join(values.slice(block.parameters.length)), rest: null };
  }

  /** Run a block that is called with arguments. */
  invoke(block, handed, scope, more = {}) {
    // A block that calls itself brings nothing new.
    if (this.running.has(block.id)) return NOTHING;
    this.running.add(block.id);
    const result = this.block(block, scope, { ...handed, ...more });
    this.running.delete(block.id);
    return result;
  }

  statement(node, scope) {
    if (node.type === 'chain') {
      const [first, ...rest] = node.pipelines;
      let result = first === undefined ? NOTHING : this.pipeline(first, scope);
      for (const pipeline of rest) result = join([result, this.branch(scope, (inner) => this.pipeline(pipeline, inner))]);
      return result;
    }
    if (node.type === 'if') {
      const results = [];
      const ends = [];
      for (const { condition, block } of node.branches) {
        this.body(condition, scope);
        const inner = new Scope(scope);
        if (this.matchesClean(condition, scope)) this.bind(inner, 'matches', NOTHING);
        results.push(this.uncertain(() => this.body(block.body, inner)));
        ends.push(inner);
      }
      for (const inner of ends) this.merge(scope, inner);
      return join(results);
    }
    if (node.type === 'loop') return this.loop(node, scope);
    if (node.type === 'switch') {
      const value = this.body(node.value, scope);
      const results = node.clauses.map(({ test, block }) => {
        if (test !== null) this.value(test, scope, value);
        if (value.uses.length > 0) this.bind(scope, 'matches', value);
        return this.block(block, scope, { input: value });
      });
      return join(results);
    }
    if (node.type === 'branches') return join(node.blocks.map((block) => this.block(block, scope)));
    if (node.type === 'inline') return this.body(node.block.body, scope);
    if (node.type === 'silent') {
      this.statement(node.value, scope);
      if (node.keyword === 'exit' || node.keyword === 'throw') this.endStack.at(-1).ended = true;
      return NOTHING;
    }
    if (node.type === 'function') {
      const { name, block } = node;
      if (!this.functions.has(name)) this.functions.set(name, new Map());
      this.functions.get(name).set(block.id, block);
      // Something above calls it, and the next pass knows it from the start.
      if (this.missing.delete(name)) this.changed = true;
      const known = (key) => this.later.get(`${key} ${block.id}`) ?? NOTHING;
      const given = new Map(block.parameters.map((parameter) => [variableKey(parameter.name), join([known(`call ${variableKey(parameter.name)}`), known('rest')])]));
      const inner = new Scope(scope);
      for (const [key, value] of this.seen.get(block.id) ?? []) this.bind(inner, key, value);
      const outside = this.inside;
      this.inside = block.id;
      this.remember(`out ${block.id}`, this.block(block, inner, { input: known('input'), args: known('args'), given, isFunction: true }));
      this.inside = outside;
      return NOTHING;
    }
    if (node.type === 'parameters') {
      // The parameters of the script itself. Those of a block have their value already.
      for (const parameter of node.names) {
        if (scope.get(variableKey(parameter.name)) === undefined) this.bind(scope, variableKey(parameter.name), this.typed(parameter, this.value(parameter.preset, scope)), parameter);
      }
      return NOTHING;
    }
    return this.value(node, scope);
  }

  /** True for `if ($clean -match '...')`. Only a match that succeeds replaces $Matches. */
  matchesClean(condition, scope) {
    const pipelines = condition.length === 1 ? condition[0].pipelines ?? [] : [];
    const element = pipelines.length === 1 && pipelines[0].length === 1 ? pipelines[0][0] : null;
    if (element?.type !== 'value' || element.value?.type !== 'operators') return false;
    const { items } = element.value;
    if (items.length !== 3 || !/^[ci]?match$/.test(items[1])) return false;
    const left = this.value(items[0], scope);
    return left.uses.length === 0 && !left.list;
  }

  loop(node, scope) {
    return this.branch(scope, (inner) => {
      const condition = this.body(node.condition, inner);
      // What the pass before left behind.
      for (const [key, { value, target }] of this.loops.get(node.id) ?? []) this.bind(inner, key, join([inner.get(key)?.value, value]), target);
      if (node.target !== undefined) this.assign(inner, node.target, { ...condition, list: false }, true);
      const end = new Scope(inner);
      const result = this.body(node.block.body, end);
      this.merge(inner, end);
      const kept = this.loops.get(node.id) ?? new Map();
      for (const [key, entry] of end.names) {
        const known = kept.get(key);
        if (key === '_' || entry.value.uses.every((use) => known?.value.uses.some((other) => other.sourceEnv === use.sourceEnv))) continue;
        kept.set(key, { value: join([known?.value, entry.value]), target: entry.target });
        this.changed = true;
      }
      if (kept.size > 0) this.loops.set(node.id, kept);
      return result;
    });
  }

  pipeline(elements, scope) {
    let input = null;
    for (const element of elements) {
      if (!this.charge()) return NOTHING;
      if (element.type === 'command') input = this.command(element, scope, input);
      else {
        input = this.value(element.value, scope, input);
        for (const target of element.redirections) this.value(target, scope);
        if (element.redirections.length > 0) {
          this.redirected?.(input, element.redirections, element);
          input = NOTHING;
        }
      }
    }
    return input ?? NOTHING;
  }

  value(node, scope, input = null) {
    if (node === null || node === undefined || !this.charge()) return NOTHING;
    switch (node.type) {
      case 'variable': {
        this.touch(node);
        return this.read(scope, node);
      }
      case 'text': return { ...NOTHING, literal: node.text, head: node.text.value };
      case 'string': {
        if (node.values.length === 0) return { ...NOTHING, literal: node.text, head: node.text.value };
        const values = node.values.map((value) => this.value(value, scope));
        // "$code" is the text of the variable.
        if (values.length === 1 && node.text.value.length === 1) return { ...values[0], list: false };
        return join(values, { list: false, literal: node.text, head: node.text.value.slice(0, node.head) });
      }
      case 'word': return this.word(node, scope, input);
      case 'group': {
        const value = this.body(node.body, scope);
        return node.list === true ? { ...value, list: true, literal: null } : value;
      }
      case 'hash': {
        const values = node.body.map((value) => this.value(value, scope));
        const entries = node.keys === null || node.keys.length > MAX_TABLE_KEYS ? undefined : new Map(node.keys.map((key, index) => [key, values[index]]).filter(([key]) => key !== null));
        return join(values, { list: false, entries });
      }
      case 'block': return { ...NOTHING, block: node, output: this.block(node, scope, { input }) };
      case 'cast': {
        const value = this.value(node.value, scope, input);
        return PLAIN_TYPE.test(node.name) ? NOTHING : value;
      }
      case 'unary': {
        const value = this.value(node.value, scope, input);
        if (node.operator === 'join') return { ...value, list: false };
        if (/^[ci]?split$|^,$/.test(node.operator)) return { ...value, list: true, literal: null };
        return node.operator === '' && value.uses.length === 0 ? value : NOTHING;
      }
      case 'index': {
        const value = this.value(node.value, scope, input);
        this.body(node.index, scope);
        return value.uses.length === 0 ? NOTHING : { ...value, list: false, literal: null };
      }
      case 'member': return this.member(node, scope, input);
      case 'operators': return this.operators(node.items, scope, input);
      case 'assignment': {
        const value = this.statement(node.value ?? { type: 'none' }, scope);
        // In "$a, $b = ..." each name can get any part.
        const targets = node.targets.length > 1 ? { ...value, literal: null, list: false } : value;
        for (const target of node.targets) this.assign(scope, target, targets, node.replaces);
        return { ...value, quiet: true };
      }
      case 'known': return node.value;
      case 'chain': return this.statement(node, scope);
      case 'none': case 'type': return NOTHING;
      default: return this.statement(node, scope);
    }
  }

  word(node, scope, input) {
    if (node.parts.length === 1) return this.value(node.parts[0], scope, input);
    const values = node.parts.map((part) => this.value(part, scope, input));
    let text = '';
    const places = [];
    let head = null;
    for (const [index, { literal, head: start }] of values.entries()) {
      if (literal === null) {
        head ??= text;
        text += '0';
        places.push(places.length === 0 ? node.start : places[places.length - 1] + 1);
      } else {
        if (!this.charge(1 + literal.value.length / 16)) return NOTHING;
        if (head === null && start.length < literal.value.length) head = text + start;
        text += literal.value;
        for (let at = 0; at < literal.value.length; at += 1) places.push(literal.at(at));
      }
      if (index === values.length - 1) head ??= text;
    }
    return join(values, { list: false, literal: new Text(text, places), head: head ?? '' });
  }

  member(node, scope, input) {
    const object = this.value(node.value, scope, input);
    const name = node.name ?? (node.member === null ? null : this.value(node.member, scope).literal?.value.toLowerCase()) ?? null;
    if (node.args === null) return PLAIN_MEMBER.test(name ?? '') || object.uses.length === 0 ? NOTHING : { ...object, literal: null };
    const calls = name === 'foreach' || name === 'where';
    const args = calls ? join(node.args.map((arg) => {
      const value = this.value(arg.type === 'chain' ? arg.pipelines[0]?.[0]?.value : arg, scope, object);
      return value.output ?? value;
    })) : this.body(node.args, scope);
    if (object.block !== undefined && /^invoke(?:returnasis)?$/.test(name ?? '')) {
      const items = this.listed(node.args)?.map((item) => this.value(item, scope));
      const handed = items === undefined ? { given: new Map(), args, rest: args } : this.handInOrder(object.block, items);
      return this.invoke(object.block, handed, scope, { child: true });
    }
    if (node.value.type === 'type') {
      if (/(?:^|\.)scriptblock$/.test(node.value.name) && name === 'create') {
        this.run(args, scope, '[scriptblock]::Create');
        return NOTHING;
      }
      if (PLAIN_TYPE.test(node.value.name) || PLAIN_MEMBER.test(name ?? '') || /(?:^|\.)math$/.test(node.value.name)) return NOTHING;
      return { ...args, literal: null, list: name === 'split' };
    }
    if (ADDS_TO_OBJECT.test(name ?? '')) {
      // `$list.Append(1).Append(2)` adds to $list, too.
      let holder = node.value;
      while (holder.type === 'member' && holder.args !== null && ADDS_TO_OBJECT.test(holder.name ?? '')) holder = holder.value;
      this.addTo(scope, holder, args);
    }
    if (PLAIN_MEMBER.test(name ?? '')) return NOTHING;
    if (name === 'where') return object;
    return join([object, args], { literal: null, list: name === 'split' || object.list });
  }

  /** The values of `a, b` between brackets, or undefined when it is something else. */
  listed(statements) {
    const element = statements.length === 1 && statements[0].pipelines?.length === 1 && statements[0].pipelines[0].length === 1 ? statements[0].pipelines[0][0] : null;
    if (element?.type === 'value' && isOneText(element.value)) return [element.value];
    if (element?.type !== 'value' || element.value?.type !== 'operators') return undefined;
    const { items } = element.value;
    return items.every((item, index) => (index % 2 === 0 ? typeof item !== 'string' : item === ',')) ? items.filter((item) => item !== ',') : undefined;
  }

  /** From the weakest operator to the strongest. */
  operators(items, scope, input) {
    const values = items.map((item) => (typeof item === 'string' ? item : null));
    let logical = false;
    const results = [];
    let start = 0;
    for (let index = 0; index <= items.length; index += 1) {
      const operator = values[index] ?? null;
      const isEnd = index === items.length;
      if (!isEnd && (operator === null || !(LOGICAL.test(operator) || operator === '?' || operator === ':' || operator === '??'))) continue;
      const value = this.comparisons(items.slice(start, index), scope, input);
      start = index + 1;
      if (operator !== null && LOGICAL.test(operator)) logical = true;
      // The condition of "a ? b : c" does not come out.
      if (operator !== '?') results.push(value);
    }
    return logical ? NOTHING : results.length === 1 ? results[0] : join(results);
  }

  comparisons(items, scope, input) {
    let result = null;
    let pending = null;
    let start = 0;
    for (let index = 0; index <= items.length; index += 1) {
      const isOperator = index < items.length && typeof items[index] === 'string' && COMPARISON.test(items[index]);
      if (index < items.length && !isOperator) continue;
      const group = items.slice(start, index);
      const value = this.arithmetic(group, scope, input);
      result = pending === null ? value : this.compare(result, pending, value, group, scope);
      pending = items[index];
      start = index + 1;
    }
    return result ?? NOTHING;
  }

  compare(left, operator, right, group, scope) {
    if (/replace$/.test(operator)) return join([left, right], { list: left.list });
    if (/split$/.test(operator)) return left.uses.length === 0 ? NOTHING : { ...left, list: true, literal: null };
    if (operator === 'join') return join([left, right], { list: false });
    if (operator === 'as') return group[0]?.type === 'type' && PLAIN_TYPE.test(group[0].name) ? NOTHING : left;
    if (/^[ci]?match$/.test(operator) && left.uses.length > 0) this.bind(scope, 'matches', { ...left, literal: null });
    // On a list these pick elements.
    return FILTERS.test(operator) && left.list ? { ...left, literal: null } : NOTHING;
  }

  arithmetic(items, scope, input) {
    if (items.length === 1) return this.value(items[0], scope, input);
    const values = items.map((item) => (typeof item === 'string' ? null : this.value(item, scope, input)));
    if (items.some((item) => item === '-' || item === '/' || item === '%' || item === '..')) return NOTHING;
    return join(values, { literal: null, list: items.includes(',') });
  }

  /** Text that PowerShell runs. Fixed text is read as a script of its own. */
  run(value, scope, consumer, { kind = 'dangerous-consumer', ownProcess = false } = {}) {
    if (this.report(value, kind, consumer)) return NOTHING;
    if (value.block !== undefined || value.literal === null || value.literal.value === '') return NOTHING;
    if (this.nesting >= MAX_NESTED_SCRIPTS) {
      this.note('shell-parser-depth-limit', 'PowerShell reader nesting limit reached; the rest of the script was not analyzed');
      return NOTHING;
    }
    let script = this.scripts.get(value.literal);
    if (script === undefined) {
      if (!this.charge(1 + Math.ceil(value.literal.value.length / 16))) return NOTHING;
      script = new Reader(value.literal, this.note).statements('');
      this.scripts.set(value.literal, script);
    }
    this.nesting += 1;
    const result = ownProcess ? this.body(script, new Scope(scope, { onlyEnv: true })) : this.branch(scope, (inner) => this.body(script, inner));
    this.nesting -= 1;
    return result;
  }

  /** An argument. `@name` hands over what the variable holds. */
  argument(node, scope, input) {
    const text = node.type === 'word' && node.parts.length === 1 && node.parts[0].type === 'text' ? node.parts[0].text.value : '';
    const value = this.value(node, scope, input);
    // Behind the work limit there is no text.
    if (!/^@\w+$/.test(text) || value.literal === null) return value;
    const held = this.read(scope, { name: text.slice(1), start: value.literal.at(0), end: value.literal.end(text.length) });
    const key = variableKey(text.slice(1));
    this.splatted.add(key);
    const entries = this.touched.has(key) ? undefined : held.entries;
    return held.uses.length === 0 && !entries ? value : { ...held, literal: null, list: true, head: text, entries };
  }

  command(node, scope, input) {
    const { name: nameNode } = node;
    if (nameNode.type === 'block') {
      const values = node.args.map((arg) => this.argument(arg, scope, input));
      return this.invoke(nameNode, this.hand(nameNode, node.args, values, node.continued), scope, { input: input ?? NOTHING, child: node.called === '&', sure: node.called === '.' });
    }
    const chosen = this.value(nameNode, scope);
    if (node.called !== '' && this.report(chosen, 'command-word', 'PowerShell')) {
      for (const arg of node.args) this.value(arg, scope, input);
      return NOTHING;
    }
    const args = node.args.map((arg) => this.argument(arg, scope, input));
    for (const target of node.redirections) this.value(target, scope);
    if (node.called !== '' && chosen.block !== undefined) {
      return this.invoke(chosen.block, this.hand(chosen.block, node.args, args, node.continued), scope, { input: input ?? NOTHING, child: true });
    }
    let name = chosen.literal === null ? '' : bare(chosen.literal.value);
    let rest = args;
    while (PREFIXES.test(name)) {
      const index = rest.findIndex((arg) => !/^-|=/.test(arg.head));
      if (index === -1 || rest[index].literal === null) return NOTHING;
      name = bare(rest[index].literal.value);
      rest = rest.slice(index + 1);
    }
    const result = this.call(name, rest, scope, input, node);
    if (node.redirections.length > 0) {
      this.redirected?.(result, node.redirections, node);
      return NOTHING;
    }
    return result;
  }

  /** The block of a job or of Invoke-Command and the arguments for it, wherever their options stand. */
  jobParts(args, node, scope, input) {
    const blocks = [];
    const values = [];
    const nodes = [];
    let option = '';
    const take = (value, from, isPart = false) => {
      // A block behind the arguments is the one to run.
      if (/^(?:a|ar\w*)$/.test(option) && (isPart || value.block === undefined || values.length === 0)) {
        values.push(value);
        nodes.push(from);
        // -InitializationScript gets no arguments.
      } else if (value.block !== undefined && !/^in/.test(option)) blocks.push({ block: value.block, isNamed: /^s/.test(option) });
    };
    for (const [index, value] of args.entries()) {
      const from = node.args[index];
      const parts = from?.type === 'word' ? from.parts : [];
      const text = parts[0]?.type === 'text' ? parts[0].text.value : '';
      const found = !node.continued.has(index) && DASHES.includes(text[0] ?? ' ') ? OPTION.exec(text) : null;
      if (found === null) {
        take(value, from, node.continued.has(index));
        continue;
      }
      option = found[1].toLowerCase();
      // `-Name:value` is one word.
      if (parts.length === 2 && found[0].length === text.length) take(this.value(parts[1], scope, input), parts[1]);
      else if (found[0].length < text.length || parts.length > 1) take(value, from);
    }
    return { block: (blocks.find(({ isNamed }) => isNamed) ?? blocks[0])?.block, values, nodes };
  }

  callFunction(block, args, scope, input, node) {
    const handed = this.hand(block, node.args, args, node.continued, input);
    for (const [key, value] of handed.given) this.remember(`call ${key} ${block.id}`, value);
    if (handed.rest !== null) this.remember(`rest ${block.id}`, handed.rest);
    const { presets } = this.shape(block);
    for (const key of presets) {
      if (handed.given.has(key)) continue;
      presets.delete(key);
      this.changed = true;
    }
    this.remember(`args ${block.id}`, handed.args);
    if (input !== null) this.remember(`input ${block.id}`, input);
    // A function can use what was assigned behind its definition.
    if (!this.seen.has(block.id)) this.seen.set(block.id, new Map());
    if (!this.charge(scope.names.size)) return NOTHING;
    for (const [key, { value }] of scope.names) if (value.uses.length > 0 && key !== '_' && key !== 'input') this.remember(key, value, this.seen.get(block.id));
    for (const [key, value] of this.effects.get(block.id) ?? []) this.bind(scope, key, join([scope.get(key)?.value, value]), scope.get(key)?.target ?? null);
    return this.later.get(`out ${block.id}`) ?? NOTHING;
  }

  call(name, args, scope, input, node) {
    const given = join([...args, input]);
    // An `if` can choose between two definitions, so all of them count.
    const definitions = this.functions.get(name);
    if (definitions !== undefined) {
      if (!this.charge(definitions.size)) return NOTHING;
      const results = [...definitions.values()].map((block) => this.callFunction(block, args, scope, input, node));
      return results.length === 1 ? results[0] : join(results);
    }
    this.missing.add(name);
    if (RUNS_BLOCK.test(name)) {
      const { block, values, nodes } = this.jobParts(args, node, scope, input);
      if (block !== undefined && values.length > 0) {
        // Each part of the list is an argument of the block.
        if (values.length === 1 && values[0].uses.length > 0 && !isOneText(nodes[0])) for (let count = 0; count < block.parameters.length; count += 1) values.push(values[0]);
        // A job binds as a call does. Invoke-Command on the same machine goes by the order alone.
        const { all, order } = this.shape(block);
        const isPlain = !name.startsWith('i') || (order !== null && order.length === all.length && order.every((entry, place) => entry === all[place]));
        const everything = join(values);
        return this.invoke(block, isPlain ? this.hand(block, [], values, new Set()) : { given: new Map(), args: everything, rest: everything }, scope, { child: true });
      }
    }
    if (name === 'iex' || name === 'invoke-expression') {
      const consumer = name === 'iex' ? 'iex' : 'Invoke-Expression';
      const results = [];
      if (input !== null) results.push(this.run(input, scope, consumer));
      for (const arg of args) if (!/^-[A-Za-z]+$/.test(withoutDash(arg.head)) || arg.uses.length > 0) results.push(this.run(arg, scope, consumer));
      return join(results);
    }
    if (POWERSHELLS.test(name)) return this.newPowerShell(name, args, scope, input);
    if (name === 'cmd') {
      const index = args.findIndex(({ head }) => /^\/[ckr]/i.test(head));
      if (index !== -1) this.report(join(args.slice(index)), 'interpreter-code', name);
      else if (input !== null) this.report(input, 'shell-input', name);
      return NOTHING;
    }
    if (POSIX_SHELLS.test(name)) return this.program({ code: /^-[A-Za-z]*c/, value: /^[-+][A-Za-z]*[oO]$/ }, name, args, input, false);
    const language = INLINE_CODE.find(({ names }) => names.test(name));
    if (language !== undefined) return this.program(language, name, args, input, true);
    if (name === 'foreach-object' || name === '%' || name === 'foreach') {
      const outputs = args.filter((arg) => arg.output !== undefined).map((arg) => arg.output);
      return outputs.length > 0 ? join(outputs, { literal: null }) : input ?? NOTHING;
    }
    if (name === 'where-object' || name === '?' || name === 'where') return input ?? NOTHING;
    if (name === 'set-variable' || name === 'new-variable' || name === 'sv' || name === 'nv') {
      const named = args.find((arg, index) => arg.literal !== null && !/^-/.test(arg.head) && !/^-(?:sc|o|d|v)/i.test(args[index - 1]?.head ?? ''))?.literal.value;
      if (named !== undefined) this.assign(scope, { type: 'variable', name: named, start: null, end: null }, join(args), true);
      return NOTHING;
    }
    this.fileWrite?.(name, args, input, node);
    if (PRINTS_NOTHING.test(name.replace(/^.*\\/, ''))) return NOTHING;
    // Echo hands its one argument on as it is.
    if (/^(?:write-output|echo|write)$/.test(name) && args.length === 1 && input === null) return args[0];
    return given.uses.length === 0 ? NOTHING : { ...given, literal: null };
  }

  /** `pwsh -Command text`. The new process sees the environment only. */
  newPowerShell(name, args, scope, input) {
    const runCode = (parts) => {
      for (const part of parts) if (part.block !== undefined) return NOTHING;
      const whole = parts.length === 1 ? parts[0] : this.word({ parts: parts.flatMap((part, index) => (index === 0 ? [part] : [{ ...NOTHING, literal: new Text(' ', [part.literal?.at(0) ?? 0]), head: ' ' }, part])).map((value) => ({ type: 'known', value })), start: 0 }, scope, null);
      return this.run(whole, scope, name, { ownProcess: true });
    };
    const readsInput = () => {
      if (input === null || this.report(input, 'shell-input', name)) return NOTHING;
      return this.run(input, scope, name, { ownProcess: true });
    };
    for (let index = 0; index < args.length; index += 1) {
      const text = withoutDash(args[index].head);
      const isWhole = args[index].literal !== null && args[index].literal.value.length === text.length;
      if (text === '-' && isWhole) return readsInput();
      const option = isWhole ? /^(?:--?|\/)([A-Za-z]+)$/.exec(text)?.[1].toLowerCase() : undefined;
      if (option === undefined) return name === 'powershell' && !/^[-/]/.test(text) ? runCode(args.slice(index)) : NOTHING;
      if ('command'.startsWith(option)) return args[index + 1] !== undefined && /^-$/.test(withoutDash(args[index + 1].head)) && args[index + 1].uses.length === 0 ? readsInput() : runCode(args.slice(index + 1));
      if (option === 'cwa' || 'commandwithargs'.startsWith(option)) return runCode(args.slice(index + 1, index + 2));
      if ('file'.startsWith(option)) return args[index + 1]?.literal?.value === '-' ? readsInput() : NOTHING;
      if (option === 'ec' || 'encodedcommand'.startsWith(option)) return NOTHING;
      // These take a value.
      if (/^(?:ex\w*|ep|wd|wo\w*|wi?|win\w*|o\w*|if|inp\w*|config\w*|cus\w*|set\w*|ps\w*)$/.test(option) || (name === 'powershell' && 'version'.startsWith(option))) index += 1;
    }
    return readsInput();
  }

  /** Code on the command line of another program, or on its standard input. */
  program({ code, value, last }, name, args, input, isLanguage) {
    let index = 0;
    for (; index < args.length; index += 1) {
      const text = withoutDash(args[index].head);
      if (code.test(text)) {
        // The code can be glued to the option.
        if (!this.report(args[index], 'interpreter-code', name) && args[index + 1] !== undefined && !text.includes('=')) this.report(args[index + 1], 'interpreter-code', name);
        return NOTHING;
      }
      if (last?.test(text) === true || !/^[-+]./.test(text)) break;
      if (value?.test(text) === true) index += 1;
    }
    const readsInput = index >= args.length || withoutDash(args[index].head) === '-';
    if (input !== null && readsInput && !(isLanguage && name === 'deno')) this.report(input, 'shell-input', name);
    return NOTHING;
  }
}

/**
 * The runner puts one value in the place of each `${{ ... }}` before the shell
 * starts. The readers get a plain name of the same length there.
 */
export function hideExpressions(text) {
  const parts = [];
  let from = 0;
  for (const { start, end } of findExpressions(text)) {
    parts.push(text.slice(from, start), '.', '_'.repeat(end - start - 1));
    from = end;
  }
  return parts.join('') + text.slice(from);
}

const GITHUB_ENV_VARIABLE = 'env:github_env';

/** True for the variable that names the env file of the step. */
function isEnvFileVariable(node) {
  if (node?.type === 'variable') return variableKey(node.name) === GITHUB_ENV_VARIABLE;
  return node?.type === 'word' && node.parts.length === 1 && isEnvFileVariable(node.parts[0]);
}

/** True when an argument is the env file variable, also behind `-Path:`. */
function hasEnvFileVariable(node) {
  if (isEnvFileVariable(node)) return true;
  return node?.type === 'word' && node.parts.length <= 2 && node.parts.some((part) => isEnvFileVariable(part));
}

/** Fixed text at the start of an argument, for recognizing its option. */
function argumentHead(node) {
  if (node?.type === 'word') {
    const [first] = node.parts;
    return first?.type === 'text' ? first.text.value : '';
  }
  return node?.type === 'text' ? node.text.value : '';
}

/** A parameter name and the value glued to it with a colon, when there is one. */
function parameterOf(node) {
  const text = argumentHead(node);
  if (text === '') return null;
  const normalized = withoutDash(text);
  if (!normalized.startsWith('-') || normalized.length < 2) return null;
  const body = normalized.slice(1);
  if (!/^[\p{L}_?]/u.test(body)) return null;
  const colon = body.indexOf(':');
  const name = (colon === -1 ? body : body.slice(0, colon)).toLowerCase();
  if (name === '') return null;
  const parts = node?.type === 'word' ? node.parts : [];
  return {
    name,
    attached: colon !== -1 && colon + 1 === body.length && parts.length > 1 ? parts[1] : null,
    fixed: colon === -1 ? '' : body.slice(colon + 1),
  };
}

const FILE_VALUE_OPTIONS = ['encoding', 'erroraction', 'warningaction', 'informationaction', 'errorvariable', 'warningvariable', 'informationvariable', 'outvariable', 'outbuffer', 'pipelinevariable', 'filter', 'include', 'exclude', 'width'];
const FILE_SWITCH_OPTIONS = ['append', 'passthru', 'force', 'noclobber', 'nonewline', 'confirm', 'whatif', 'verbose', 'debug'];

/** True when `short` can be the beginning of the PowerShell parameter `full`. */
function parameterPrefix(short, full) {
  return short !== '' && full.startsWith(short);
}

/** Read the parameter and positional arguments of a file-writing cmdlet. */
function fileWritePlan(name, args, nodes) {
  const isOut = name === 'out-file';
  const contentParameter = isOut ? 'inputobject' : 'value';
  const plan = { targetsEnv: false, contents: [], pathBound: false, valueBound: false, positional: [], usable: true };
  const takeValue = (node, index) => {
    if (node !== null) return { node, value: undefined };
    return { node: nodes[index], value: args[index] };
  };
  const readTarget = (target) => {
    plan.pathBound = true;
    if (target !== undefined && hasEnvFileVariable(target.node)) plan.targetsEnv = true;
  };
  const readContent = (target) => {
    plan.valueBound = true;
    if (target?.value !== undefined) plan.contents.push(target.value);
  };
  for (let index = 0; index < nodes.length; index += 1) {
    const node = nodes[index];
    const parameter = parameterOf(node);
    if (parameter === null) {
      plan.positional.push({ node, value: args[index] });
      continue;
    }
    const isTarget = isOut ? parameterPrefix(parameter.name, 'filepath') : parameterPrefix(parameter.name, 'path');
    const isLiteralTarget = parameterPrefix(parameter.name, 'literalpath');
    if (isTarget || isLiteralTarget) {
      if (parameter.attached !== null) readTarget({ node: parameter.attached, value: undefined });
      else if (parameter.fixed !== '') readTarget({ node, value: undefined });
      else if (index + 1 < nodes.length) {
        index += 1;
        readTarget(takeValue(null, index));
      }
      continue;
    }
    if (parameterPrefix(parameter.name, contentParameter)) {
      if (parameter.attached !== null) {
        plan.valueBound = true;
      } else if (index + 1 < nodes.length) {
        index += 1;
        readContent(takeValue(null, index));
      }
      continue;
    }
    if (FILE_VALUE_OPTIONS.some((option) => parameterPrefix(parameter.name, option))) {
      if (parameter.attached === null && parameter.fixed === '') index += 1;
      continue;
    }
    if (FILE_SWITCH_OPTIONS.some((option) => parameterPrefix(parameter.name, option))) continue;
    plan.usable = false;
  }
  for (const item of plan.positional) {
    if (!plan.pathBound) {
      plan.pathBound = true;
      if (hasEnvFileVariable(item.node)) plan.targetsEnv = true;
    } else if (!isOut && !plan.valueBound) {
      plan.valueBound = true;
      plan.contents.push(item.value);
    } else plan.usable = false;
  }
  return plan;
}

/** Walks a script and keeps the strings written to GITHUB_ENV. */
class EnvWriteWalk extends Walk {
  constructor(budget, note, expressions) {
    super(budget, note);
    this.expressions = expressions;
    this.writes = new Map();
  }

  capture(value) {
    if (value === null || value === undefined || value.literal === null || value.list === true) return;
    const { literal } = value;
    const uncertain = this.skipDepth > 0 || this.inside !== null || this.endStack.some((frame) => frame.ended);
    const expressionAt = new Map();
    const useAt = new Map();
    for (let index = 0; index < literal.value.length; index += 1) {
      const at = literal.at(index);
      for (const [expressionIndex, expression] of this.expressions.entries()) {
        if (at >= expression.start && at < expression.end) expressionAt.set(index, expressionIndex);
      }
      for (const [useIndex, use] of value.uses.entries()) {
        if (at >= use.start && at < use.end) useAt.set(index, useIndex);
      }
    }
    const start = literal.value.length === 0 ? literal.at(0) : literal.at(0);
    const key = `${start}|${literal.value}`;
    const earlier = this.writes.get(key);
    this.writes.set(key, {
      sure: earlier?.sure !== false && uncertain !== true,
      text: literal.value,
      start,
      uses: value.uses,
      expressions: [...new Set(expressionAt.values())],
      expressionAt,
      useAt,
      at: (index) => literal.at(index),
    });
  }

  redirected(value, targets) {
    if (targets.some((target) => isEnvFileVariable(target))) this.capture(value);
  }

  fileWrite(name, args, input, node) {
    const kind = name === 'ac' ? 'add-content' : name === 'sc' ? 'set-content' : name;
    if (!/^(?:out-file|add-content|set-content)$/.test(kind)) return;
    const plan = fileWritePlan(kind, args, node.args);
    if (!plan.targetsEnv) return;
    if (input !== null) this.capture(input);
    if (plan.usable !== true) return;
    for (const content of plan.contents) this.capture(content);
  }
}

/**
 * Collect the literal writes a PowerShell script makes to `$env:GITHUB_ENV`.
 * Expressions in the script keep their places but do not run as PowerShell.
 *
 * @param {string} script PowerShell source, already decoded out of workflow YAML.
 * @param {Array<{name: string, sourceEnv: string, oneLine?: boolean}>} initialTaint Untrusted names in the environment.
 */
export function collectPowerShellEnvWrites(script, initialTaint) {
  const diagnostics = [];
  const note = (code, message) => {
    if (!diagnostics.some((entry) => entry.code === code)) diagnostics.push({ code, message });
  };
  const text = String(script);
  const statements = new Reader(new Text(hideExpressions(text), null), note).statements('');
  const walk = new EnvWriteWalk({ remaining: WORK_LIMIT }, note, findExpressions(text));
  for (let pass = 0; pass < MAX_PASSES; pass += 1) {
    walk.changed = false;
    const scope = new Scope(null, { onlyEnv: true });
    for (const { name, sourceEnv, oneLine } of initialTaint) {
      walk.bind(scope, `env:${name.toLowerCase()}`, { ...NOTHING, uses: [{ sourceEnv, oneLine }] }, { source: true });
    }
    walk.body(statements, new Scope(scope));
    if (!walk.changed) break;
  }
  return { writes: [...walk.writes.values()].sort((left, right) => left.start - right.start), diagnostics };
}

/**
 * Analyze one PowerShell run script for uses of untrusted environment names.
 * The answer has the shape that `analyzeShellTaint` gives for POSIX shells.
 *
 * @param {string} script PowerShell source, already decoded out of workflow YAML.
 * @param {Array<{name: string, sourceEnv: string}>} initialTaint Untrusted names in the environment.
 */
export function analyzePowerShellTaint(script, initialTaint) {
  const diagnostics = [];
  const note = (code, message) => {
    if (!diagnostics.some((entry) => entry.code === code)) diagnostics.push({ code, message });
  };
  const statements = new Reader(new Text(hideExpressions(String(script)), null), note).statements('');
  const walk = new Walk({ remaining: WORK_LIMIT }, note);
  for (let pass = 0; pass < MAX_PASSES; pass += 1) {
    walk.changed = false;
    const scope = new Scope(null, { onlyEnv: true });
    for (const { name, sourceEnv } of initialTaint) {
      walk.bind(scope, `env:${name.toLowerCase()}`, { ...NOTHING, uses: [{ sourceEnv }] }, { source: true });
    }
    walk.body(statements, new Scope(scope));
    // Text that a loop or a call brings back needs one more pass.
    if (!walk.changed) break;
  }
  const events = [...walk.events.values()].sort((left, right) => left.start - right.start || left.end - right.end || (left.sourceEnv < right.sourceEnv ? -1 : left.sourceEnv > right.sourceEnv ? 1 : 0));
  return { events, diagnostics };
}
