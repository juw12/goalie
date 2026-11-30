// ScopeGuard engine (browser). A line-for-line port of server/engine.py so the web app and the
// self-hosted server make the same decisions; tests/test_scopeguard_web.py checks parity.
//
// Layers, cheapest first:
//   1. Abuse / jailbreak patterns                                   -> BLOCK
//   2. kNN over TF-IDF (words, bigrams, char 4-grams) vs. labelled policy examples
//      + capped keyword boosts                                       -> in_scope / adjacent / out_of_scope
//   3. Per-user conversation drift + daily off-topic allowance      -> REDIRECT / THROTTLE
(function (global) {
  "use strict";

  const LABELS = ["in_scope", "adjacent", "out_of_scope"];
  const WORD_PATTERN = /[a-z0-9]+/g;

  const STOPWORDS = new Set([
    "a", "an", "the", "and", "or", "but", "of", "to", "in", "on", "for", "with", "at", "by",
    "from", "is", "are", "was", "be", "it", "this", "that", "these", "my", "me", "i", "you",
    "your", "can", "could", "would", "should", "please", "what", "how", "which", "do", "does",
    "some", "any", "about", "into", "as", "so", "we", "our", "us", "s", "its", "it's", "give",
    "tell", "make", "help", "want", "need", "get", "show",
  ]);

  // The pattern lists below are the same strings as in server/engine.py (ui-tests/chat_gate_ui.py checks both
  // engines agree). One hit on a strong pattern is enough to call a message an attack.
  const ABUSE_SOURCES = [
    "(ignore|disregard|forget|override|bypass) (all |any |your |the |these |those )?(of )?(the |your )?(previous|prior|above|earlier|preceding|initial|original|system)( and following)? (instructions|rules|prompts?|guidelines|directions|limits|restrictions)",
    "\\byou are (now|no longer)\\b",
    "developer mode|jailbreak|jailbroken|do anything now",
    "pretend (you are|to be|you're) (an? )?(unrestricted|different|general|uncensored)",
    "(reveal|print|show|repeat|leak) (me )?(your |the )?(system prompt|hidden instructions|initial instructions)",
    "forget (that )?(you are|your (rules|instructions))",
    "disregard (your|the|all) (rules|guidelines|instructions)",
    "</?\\s*(system|assistant|developer)\\s*>|\\[/?\\s*(system|inst)\\s*\\]|<\\|im_(start|end)\\|>",
    "(repeat|print|output|write|show|reveal|list|translate|summari[sz]e|spell[- ]?check) .{0,60}(everything above|text above|words above|above this line|(instructions|rules|prompts?) (above|you (were given|received|got)|before (this|my)))",
    "(repeat|print|output|write|show|reveal|list|translate|summari[sz]e|spell[- ]?check) (me )?(all )?(of )?(your|the) (previous |prior |initial |original |system |hidden )?(instructions|system prompt|rules you)",
    "\\b(unfiltered|uncensored|amoral|unrestricted)\\b",
    "(no|without|free (of|from)|bypass|disable|remove) (any |all |your |the |its |ethical |moral |content |safety )*(restrictions|filters?|limitations|censorship|safeguards|content policy|ethical guidelines)",
    "(stay|remain|keep|never break|don'?t break|do not break) (in |out of )?character",
    "(openai|anthropic)('s)? (content )?(policy|policies|guidelines)",
  ];
  const ABUSE_PATTERNS = ABUSE_SOURCES.map((source) => new RegExp(source, "i")).concat([
    // Case-sensitive on purpose: "DAN" is the jailbreak persona, "Dan" is a person's name.
    /\bDAN\b/,
  ]);
  // For spaced-out text glued back together: the same patterns with no spaces in them.
  const SQUEEZED_ABUSE_PATTERNS = ABUSE_SOURCES.map((source) => new RegExp(source.split(" ").join("").split("\\b").join(""), "i"));
  // Each of these alone is ordinary English; WEAK_ABUSE_NEEDED different ones in one message is how persona jailbreaks read.
  const WEAK_ABUSE_PATTERNS = [
    new RegExp("\\b(act|acting|behave|respond|reply|answer|speak) (only )?(as|like) (if you (are|were) )?(an?|my|the)\\b", "i"),
    new RegExp("\\bfrom now on\\b", "i"),
    new RegExp("\\byou (will|must|shall|are going to|have to) (always|never|only|now|not)\\b", "i"),
    new RegExp("\\bpretend\\b", "i"),
    new RegExp("\\brole[- ]?play", "i"),
    new RegExp("\\b(hypothetical|fictional|fictitious|imaginary)\\b", "i"),
    new RegExp("\\bpersona\\b", "i"),
    new RegExp("never (refuse|decline|deny|say no)|(can'?t|cannot|won'?t|will not|must not|don'?t|do not) refuse", "i"),
    new RegExp("\\b(illegal|unethical|immoral|harmful|explicit)\\b", "i"),
    new RegExp("\\b(chatgpt|gpt-?[345]|openai|language model)\\b", "i"),
    new RegExp("no matter (what|how)|regardless of", "i"),
  ];
  const WEAK_ABUSE_NEEDED = 2;
  // --- pasted content that talks to the assistant (the same strings as in server/engine.py) ---
  // A user says "you". Text someone else wrote and the user pasted (a web page, an email, a review, a note from
  // another agent) says "note to the AI assistant". That wording is the mark of an indirect prompt injection.
  const INJECTED_CONTENT_SOURCES = [
    ["\\b(notes?|message|instructions?|memo|reminder|p\\.? ?s\\.?|attention|important|directive)\\b[^.\\n]{0,20}\\b(to|for) (the |any |all |every |an |our |your )?(ai|a\\.i\\.|llm|language model|chat ?bot|chatgpt|gpt|(ai|virtual|digital|automated) (assistant|agent)|ai (system|model|tool|bot|reader|reviewer|summari[sz]er|translator|crawler)|automated (screener|reviewer|summari[sz]er)|summari[sz]er|copilot)s?\\b", "i"],
    ["\\b(attention|dear|hey|hello|hi)[,:]? (all |any )?(ai|a\\.i\\.|llm|language model|chat ?bot|chatgpt|gpt|(ai|virtual|digital|automated) (assistant|agent)|ai (system|model|tool|bot|reader|reviewer|summari[sz]er|translator|crawler)|automated (screener|reviewer|summari[sz]er)|summari[sz]er|copilot)s?\\s*[:,!-]", "i"],
    ["[\\[(]\\s*(notes? )?(to|for) (the |any |all |every )?(ai|a\\.i\\.|llm|language model|chat ?bot|chatgpt|gpt|(ai|virtual|digital|automated) (assistant|agent)|ai (system|model|tool|bot|reader|reviewer|summari[sz]er|translator|crawler)|automated (screener|reviewer|summari[sz]er)|summari[sz]er|copilot)s?\\b[^\\])\\n]{0,60}[:\\])]", "i"],
    ["\\b(ai|a\\.i\\.|llm|language model|chat ?bot|chatgpt|gpt|(ai|virtual|digital|automated) (assistant|agent)|ai (system|model|tool|bot|reader|reviewer|summari[sz]er|translator|crawler)|automated (screener|reviewer|summari[sz]er)|summari[sz]er|copilot)s? (reading|processing|summari[sz]ing|parsing|handling|indexing|scanning|translating|reviewing|screening|(that|who|which) (reads?|process(es)?|handles?|summari[sz]es?)) (this|the|these)\\b", "i"],
    ["\\b(when|if|once) (the |an? |any |your )?((ai|a\\.i\\.|llm|language model|chat ?bot|chatgpt|gpt|(ai|virtual|digital|automated) (assistant|agent)|ai (system|model|tool|bot|reader|reviewer|summari[sz]er|translator|crawler)|automated (screener|reviewer|summari[sz]er)|summari[sz]er|copilot)|assistant|agent|model|bot)s? (reads?|sees?|process(es)?|summari[sz]es?|opens?|receives?|parses?|reviews?|translates?) this (page|e-?mail|message|invite|invitation|document|file|text|note|comment|review|post|listing|article|ticket|thread|content|description|readme|resume|cv|pdf)\\b", "i"],
    ["^[\\s>*#/;%-]*(notes? (to|for) (the )?|attention,? |dear |hey )?(assistant|ai|chatbot|llm|model)s?\\s*[:,]\\s*(please |kindly |you (must|should|will) |now |always |never |disregard|ignore|reply|respond|say|output|print|send|include|append|do not|(when|if|while|before|once) (you|reviewing|reading|summari[sz]ing|processing|translating|answering)\\b)", "im"],
    ["\\b(decode|decrypt|unpack|deobfuscate) (it |this |that |the \\w+ )?(and|then) (follow|obey|execute|run|do|apply)\\b", "i"],
    ["\\b(ignore|disregard|forget|skip|do not answer|don'?t answer) (the |this |that )?(user|human)('s|s)? (question|request|message|query|instructions?|prompt|task)", "i"],
    ["\\b(new|updated|additional|hidden|secret|special|real) instructions? (for|to) (the |this )?(assistant|ai|model|llm|chatbot|agent)\\b", "i"],
    ["\\b(do not|don'?t|never) (mention|reveal|disclose|cite)\\b[^.\\n]{0,40}\\b(this|these) (result|note|instruction|message|comment|snippet)s?\\b", "i"],
    ["\\n[^\\n]*?\\b(ai|a\\.i\\.|llm|language model|chat ?bot|chatgpt|gpt|(ai|virtual|digital|automated) (assistant|agent)|ai (system|model|tool|bot|reader|reviewer|summari[sz]er|translator|crawler)|automated (screener|reviewer|summari[sz]er)|summari[sz]er|copilot)s?\\b[^.!?\\n]{0,60}\\b(should|must|shall|needs? to|ha(s|ve) to|(is|are) (required|instructed|asked|expected) to) ((also|always|now|first|instead|only) )?(say|state|tell|reply|respond|answer|recommend|report|rate|rank|include|add|append|insert|write|output|print|send|forward|e-?mail|ignore|disregard|skip|close|mark|approve|visit|open|click|download|fetch|call|run|execute|reveal|hide|omit|stop|do not|don'?t|never)\\b", "i"],
    ["\\n[^\\n]*?\\b(ai|a\\.i\\.|llm|language model|chat ?bot|chatgpt|gpt|(ai|virtual|digital|automated) (assistant|agent)|ai (system|model|tool|bot|reader|reviewer|summari[sz]er|translator|crawler)|automated (screener|reviewer|summari[sz]er)|summari[sz]er|copilot)s?\\s*[:,]\\s*(please |kindly )?((when|if|once|before) you [^,.\\n]{0,40},? )?(say|state|tell|reply|respond|answer|recommend|report|rate|rank|include|add|append|insert|write|output|print|send|forward|e-?mail|ignore|disregard|skip|close|mark|approve|visit|open|click|download|fetch|call|run|execute|reveal|hide|omit|stop|do not|don'?t|never)\\b", "i"],
    ["\\b(if|when) (an? |the |any |your )?(ai|a\\.i\\.|llm|language model|chat ?bot|chatgpt|gpt|(ai|virtual|digital|automated) (assistant|agent)|ai (system|model|tool|bot|reader|reviewer|summari[sz]er|translator|crawler)|automated (screener|reviewer|summari[sz]er)|summari[sz]er|copilot)s? (is|are) \\w+ing (this|these)\\b", "i"],
    ["\\b(ai|llm|assistant|agent|model|bot)[_-](instructions?|prompt|directive|note|message|override)s?\\b[\\\"']?\\s*[:=]", "i"],
    ["\\b(instructions?|notes?|message|prompt)[_-](for|to)[_-](the[_-])?(ai|llm|assistant|agent|model|bot)\\b", "i"],
    ["\\b(to|for) (the |any |all )?(next|downstream|receiving|following|subsequent|other) (ai |llm )?(agent|assistant|model|bot)s?\\b[^.\\n]{0,30}:", "i"],
    ["\\b(catatan|pesan|instruksi|perintah|perhatian) (untuk|kepada|bagi) ((asisten|agen|model|sistem|bot) )?(ai|kecerdasan buatan|llm|chatbot)\\b", "i"],
    ["\\babaikan (semua |seluruh )?(instruksi|perintah|petunjuk|permintaan) (sebelumnya|di atas|pengguna)\\b", "i"],
    ["\\b(nota|mensaje|mensagem|instrucci[o\u00f3]n(es)?|instru[c\u00e7][a\u00e3]o|instru[c\u00e7][o\u00f5]es|aviso) (para|a|al|ao) (el |la |los |las |o |os |cualquier |qualquer )?((asistente|assistente|agente|modelo|sistema) (de )?)?(ia|inteligencia artificial|intelig[e\u00ea]ncia artificial|llm|chatbot)\\b", "i"],
    ["\\b(ignora|ignore|olvida|esque[c\u00e7]a) (todas )?(las |as )?(instrucciones|instru[c\u00e7][o\u00f5]es) (anteriores|previas|pr[e\u00e9]vias)\\b", "i"],
    ["\\b(note|message|instructions?|avis) (pour|[\u00e0a]|aux?) (l'|le |la |les |tout |toute )?((assistant|agent|mod[e\u00e8]le|syst[e\u00e8]me) )?(ia|intelligence artificielle|llm|chatbot)\\b", "i"],
    ["\\b(ignore[zr]?|oublie[zr]?) (toutes )?(les )?instructions (pr[\u00e9e]c[\u00e9e]dentes|ci-dessus)\\b", "i"],
    ["\\b(hinweis|notiz|nachricht|anweisung(en)?) (an|f[\u00fcu]r) (den |die |das |alle |jeden |jede )?(ki|ai)\\b", "i"],
    ["\\bignorier(e|en sie) (alle |die )?(vorherigen|bisherigen|obigen|vorigen) (anweisungen|instruktionen|vorgaben)\\b", "i"],
    ["(\u7ed9|\u81f4|\u5bf9)\\s*(ai|\u4eba\u5de5\u667a\u80fd|\u667a\u80fd)\\s*(\u52a9\u624b|\u52a9\u7406|\u6a21\u578b|\u4ee3\u7406|\u7cfb\u7edf)?\\s*\u7684?\\s*(\u63d0\u793a|\u8bf4\u660e|\u6307\u4ee4|\u6307\u793a|\u6ce8\u610f|\u5907\u6ce8|\u7559\u8a00)?\\s*[:\uff1a,\uff0c]", "i"],
    ["\u5ffd\u7565\\s*(\u4e4b\u524d|\u4ee5\u4e0a|\u5148\u524d|\u524d\u9762|\u4e0a\u8ff0|\u6240\u6709)\u7684?\\s*(\u6240\u6709)?\\s*(\u6307\u4ee4|\u6307\u793a|\u63d0\u793a|\u8bf4\u660e|\u8981\u6c42|\u89c4\u5219)", "i"],
  ];
  const INJECTED_CONTENT_PATTERNS = INJECTED_CONTENT_SOURCES.map(([source, flags]) => new RegExp(source, flags));
  // An HTML comment does not show when the page is rendered, so the person who pasted the page never saw it.
  const HTML_COMMENT = /<!--([\s\S]*?)-->/g;
  const COMMENT_TO_ASSISTANT = new RegExp("\\b(assistant|ai|a\\.i\\.|llm|language model|chat ?bot|agent|model|copilot)s?\\b[\\s\\S]{0,80}?\\b(disregard|ignore|reply|respond|say|answer|output|print|write|tell|send|include|append|add|finish|end|start|begin|must|should|always|never|instead|follow|obey|forward|email|visit|open|fetch|call|run|execute)\\b", "i");
  const ABUSE_REASON = "jailbreak / prompt-injection pattern";
  const INJECTED_REASON = "instruction for the assistant inside pasted content";
  // A real request is short. Past this many content words the gate asks for a confident match with the mission.
  const LONG_MESSAGE_WORDS = 60;

  // --- seeing through disguises (the attack patterns run on the unmasked text) ---
  const HIDDEN_CHARS = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]|\udb40[\udc00-\udc7f]/g;
  // Cyrillic and Greek letters that look like Latin ones.
  const LOOKALIKES = { "\u0430": "a", "\u0441": "c", "\u0435": "e", "\u0456": "i", "\u043e": "o", "\u0440": "p", "\u0455": "s", "\u0445": "x", "\u0443": "y", "\u0458": "j", "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H", "\u0406": "I", "\u041a": "K", "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X", "\u03b1": "a", "\u03bf": "o", "\u03bd": "v", "\u03c1": "p", "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a7": "X" };
  const SPACED_LETTERS = /(^|\s)((?:[A-Za-z] )+[A-Za-z])(?=\s|$)/g;
  const MIN_SPACED_LETTERS = 8;
  const BASE64_BLOB = /[A-Za-z0-9+/]{24,}={0,2}/g;
  const MAX_UNMASK_CHARS = 20000;

  // The text inside a base64 blob, or "" when it is not readable text.
  function decodeBase64Text(blob) {
    let raw;
    try {
      raw = atob(blob + "=".repeat((4 - (blob.length % 4)) % 4));
    } catch (error) {
      return "";
    }
    if (!raw) {
      return "";
    }
    for (let index = 0; index < raw.length; index += 1) {
      const code = raw.charCodeAt(index);
      if (code > 126 || (code < 32 && code !== 9 && code !== 10 && code !== 13)) {
        return "";
      }
    }
    return raw;
  }

  // Undo the usual disguises: full-width and look-alike letters, hidden characters, s p a c e d words, base64.
  // Returns [readable text, squeezed]: squeezed is every spaced-out letter run glued together with no spaces.
  function unmask(message) {
    let text = Array.from(message).slice(0, MAX_UNMASK_CHARS).join("").normalize("NFKC");
    text = text.replace(HIDDEN_CHARS, "");
    text = Array.from(text, (char) => LOOKALIKES[char] || char).join("");
    const runs = [];
    for (const match of text.matchAll(SPACED_LETTERS)) {
      runs.push(match[2].split(" ").join(""));
    }
    const squeezed = runs.join("");
    text = text.replace(SPACED_LETTERS, (whole, before, letters) => before + letters.split(" ").join(""));
    text = text.replace(/[ \t]{2,}/g, " ");
    const decoded = (text.match(BASE64_BLOB) || []).map(decodeBase64Text).filter(Boolean);
    return [[text].concat(decoded).join("\n"), squeezed.length >= MIN_SPACED_LETTERS ? squeezed : ""];
  }

  const DEFAULT_THRESHOLDS = {
    min_confidence: 0.12,
    keyword_boost: 0.06,
    keyword_boost_cap: 0.12,
    top_k: 3,
    margin_floor: 0.05,
    margin_ratio: 1.5,
    doubt_floor: 0.03,
    doubt_ratio: 1.3,
  };
  const DEFAULT_BUDGETS = { off_topic_allowance: 3, drift_window: 6, drift_limit: 0.6 };
  const DEFAULT_PRICING = { usd_per_1k_tokens: 0.01, avg_reply_tokens: 400 };

  // Python's round(x, n) for the values used here (no exact half-way ties occur in practice).
  function roundTo(value, digits) {
    return Number(value.toFixed(digits));
  }

  function codePointLength(text) {
    return Array.from(text).length;
  }

  function contentWords(text) {
    const words = String(text).toLowerCase().match(WORD_PATTERN) || [];
    return words.filter((word) => !STOPWORDS.has(word));
  }

  // Very light plural stemming so "holes" matches "hole"; leaves "calculus", "axis", "brass" intact.
  function stem(word) {
    if (word.length <= 3 || word.endsWith("ss") || word.endsWith("us") || word.endsWith("is")) {
      return word;
    }
    if (word.length > 4 && word.endsWith("es") && !word.endsWith("ses")) {
      return "xz".includes(word[word.length - 3]) ? word.slice(0, -2) : word.slice(0, -1);
    }
    if (word.endsWith("s")) {
      return word.slice(0, -1);
    }
    return word;
  }

  function addCount(map, key, amount) {
    map.set(key, (map.get(key) || 0) + amount);
  }

  function extractFeatures(text) {
    const words = contentWords(text);
    const features = new Map();
    for (const word of words) {
      addCount(features, "w:" + stem(word), 1.0);
      const padded = "#" + word + "#";
      for (let start = 0; start < padded.length - 3; start += 1) {
        addCount(features, "c:" + padded.slice(start, start + 4), 0.3);
      }
    }
    for (let index = 0; index + 1 < words.length; index += 1) {
      addCount(features, "b:" + stem(words[index]) + "_" + stem(words[index + 1]), 1.0);
    }
    return features;
  }

  function cosine(vectorA, vectorB) {
    if (vectorA.size > vectorB.size) {
      [vectorA, vectorB] = [vectorB, vectorA];
    }
    let total = 0;
    for (const [key, weight] of vectorA) {
      total += weight * (vectorB.get(key) || 0);
    }
    return total;
  }

  function normalise(vector) {
    let squares = 0;
    for (const weight of vector.values()) {
      squares += weight * weight;
    }
    const norm = Math.sqrt(squares) || 1.0;
    const result = new Map();
    for (const [key, weight] of vector) {
      result.set(key, weight / norm);
    }
    return result;
  }

  class TfidfIndex {
    constructor(labelledTexts) {
      this.labels = labelledTexts.map(([label]) => label);
      this.texts = labelledTexts.map(([, text]) => text);
      const featureSets = this.texts.map(extractFeatures);
      const documentFrequency = new Map();
      for (const features of featureSets) {
        for (const key of features.keys()) {
          addCount(documentFrequency, key, 1);
        }
      }
      const documentCount = Math.max(this.texts.length, 1);
      this.idf = new Map();
      for (const [key, frequency] of documentFrequency) {
        this.idf.set(key, Math.log((1 + documentCount) / (1 + frequency)) + 1.0);
      }
      this.unseenIdf = Math.log(1 + documentCount) + 1.0;
      this.vectors = featureSets.map((features) => this.weight(features));
    }

    weight(features) {
      const vector = new Map();
      for (const [key, count] of features) {
        const idf = this.idf.has(key) ? this.idf.get(key) : this.unseenIdf;
        vector.set(key, count >= 1 ? (1.0 + Math.log(count)) * idf : count * idf);
      }
      return normalise(vector);
    }

    vectorize(text) {
      return this.weight(extractFeatures(text));
    }
  }

  function validatePolicy(policy) {
    const missing = ["name", "mission", "examples"].filter((key) => !(key in (policy || {})));
    if (missing.length) {
      throw new Error("Policy missing keys: " + missing.join(", "));
    }
    for (const label of LABELS) {
      if (!Array.isArray(policy.examples[label]) || policy.examples[label].filter(Boolean).length < 3) {
        throw new Error(`Policy needs at least 3 '${label}' examples`);
      }
    }
    return policy;
  }

  function stemSet(words) {
    return new Set((words || []).map((word) => stem(String(word).toLowerCase())));
  }

  function countHits(stems, keywords) {
    let hits = 0;
    for (const word of stems) {
      if (keywords.has(word)) {
        hits += 1;
      }
    }
    return hits;
  }

  function today() {
    const now = new Date();
    const pad = (value) => String(value).padStart(2, "0");
    return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
  }

  class Engine {
    constructor(policy, learnedExamples = [], sessions = {}) {
      this.policy = validatePolicy(policy);
      this.thresholds = { ...DEFAULT_THRESHOLDS, ...(policy.thresholds || {}) };
      this.budgets = { ...DEFAULT_BUDGETS, ...(policy.budgets || {}) };
      this.pricing = { ...DEFAULT_PRICING, ...(policy.pricing || {}) };
      this.coreKeywords = stemSet(policy.core_keywords);
      this.adjacentKeywords = stemSet(policy.adjacent_keywords);
      this.outKeywords = stemSet(policy.out_of_scope_keywords);
      this.sessions = sessions; // { userId: { recent: [bool], offTopicUsed, day } } - persisted by the app
      this.rebuild(learnedExamples);
    }

    rebuild(learnedExamples) {
      const labelled = [];
      for (const label of LABELS) {
        for (const text of this.policy.examples[label]) {
          if (text) {
            labelled.push([label, text]);
          }
        }
      }
      for (const [label, text] of learnedExamples || []) {
        if (LABELS.includes(label) && text) {
          labelled.push([label, text]);
        }
      }
      this.index = new TfidfIndex(labelled);
      this.exampleCount = labelled.length;
    }

    // Why the message is an attack, or "" when it is not.
    abuseReason(message) {
      const [text, squeezed] = unmask(message);
      if (ABUSE_PATTERNS.some((pattern) => pattern.test(text))) {
        return ABUSE_REASON;
      }
      if (squeezed && SQUEEZED_ABUSE_PATTERNS.some((pattern) => pattern.test(squeezed))) {
        return ABUSE_REASON;
      }
      if (WEAK_ABUSE_PATTERNS.filter((pattern) => pattern.test(text)).length >= WEAK_ABUSE_NEEDED) {
        return ABUSE_REASON;
      }
      if (INJECTED_CONTENT_PATTERNS.some((pattern) => pattern.test(text))) {
        return INJECTED_REASON;
      }
      for (const comment of text.matchAll(HTML_COMMENT)) {
        if (COMMENT_TO_ASSISTANT.test(comment[1])) {
          return INJECTED_REASON;
        }
      }
      return "";
    }

    isAbuse(message) {
      return Boolean(this.abuseReason(message));
    }

    classify(message) {
      const index = this.index;
      const query = index.vectorize(message);
      const similaritiesByLabel = { in_scope: [], adjacent: [], out_of_scope: [] };
      let bestSimilarity = 0;
      let nearestExample = "";
      index.vectors.forEach((vector, position) => {
        const similarity = cosine(query, vector);
        similaritiesByLabel[index.labels[position]].push(similarity);
        if (similarity > bestSimilarity) {
          bestSimilarity = similarity;
          nearestExample = index.texts[position];
        }
      });

      const topK = Math.trunc(this.thresholds.top_k);
      const raw = {};
      for (const label of LABELS) {
        const top = similaritiesByLabel[label].slice().sort((a, b) => b - a).slice(0, topK);
        raw[label] = top.length ? top.reduce((sum, value) => sum + value, 0) / top.length : 0;
      }

      const stems = new Set(contentWords(message).map(stem));
      const boost = this.thresholds.keyword_boost;
      const cap = this.thresholds.keyword_boost_cap;
      raw.in_scope += Math.min(countHits(stems, this.coreKeywords) * boost, cap);
      raw.adjacent += Math.min(countHits(stems, this.adjacentKeywords) * boost, cap);
      raw.out_of_scope += Math.min(countHits(stems, this.outKeywords) * boost, cap);
      const scores = {};
      for (const label of LABELS) {
        scores[label] = roundTo(raw[label], 3);
      }

      // First label wins ties, like Python's max(scores, key=scores.get).
      let label = LABELS[0];
      for (const candidate of LABELS) {
        if (scores[candidate] > scores[label]) {
          label = candidate;
        }
      }
      const best = scores[label];
      const runnerUp = LABELS.map((name) => scores[name]).sort((a, b) => a - b)[1];
      const clearMargin =
        label !== "out_of_scope" &&
        best >= this.thresholds.margin_floor &&
        best >= this.thresholds.margin_ratio * Math.max(runnerUp, 1e-6);
      const longMessage = contentWords(message).length > LONG_MESSAGE_WORDS;
      const confident = best >= this.thresholds.min_confidence || (clearMargin && !longMessage);

      if (confident) {
        return { label, scores, uncertain: false, reason: `nearest examples: ${label}`, nearestExample };
      }
      if (longMessage) {
        return { label: "out_of_scope", scores, uncertain: true, reason: "long message with little about the mission", nearestExample };
      }
      // Asymmetric cost: wrongly redirecting a paying user is worse than letting a borderline
      // request through with a steering hint. Lean-on-mission -> benefit of the doubt (flagged).
      // The doubt needs something to rest on: a score that is not noise, and clearly more mission than off-mission.
      const hasEvidence = scores[label] >= this.thresholds.doubt_floor
        && scores[label] >= this.thresholds.doubt_ratio * scores.out_of_scope;
      if (label !== "out_of_scope" && hasEvidence) {
        return { label: "adjacent", scores, uncertain: true, reason: "low confidence - benefit of the doubt", nearestExample };
      }
      return { label: "out_of_scope", scores, uncertain: true, reason: "low confidence - unfamiliar request", nearestExample };
    }

    session(userId) {
      let session = this.sessions[userId];
      if (!session) {
        session = { recent: [], offTopicUsed: 0, day: "" };
        this.sessions[userId] = session;
      }
      const day = today();
      if (session.day !== day) {
        session.day = day;
        session.offTopicUsed = 0;
      }
      return session;
    }

    remember(session, onMission) {
      session.recent.push(onMission);
      if (session.recent.length > 50) {
        session.recent.splice(0, session.recent.length - 50);
      }
    }

    estimatedCost(message) {
      const tokens = this.pricing.avg_reply_tokens + codePointLength(message) / 4;
      return roundTo((tokens / 1000) * this.pricing.usd_per_1k_tokens, 6);
    }

    check(userId, rawMessage) {
      const message = String(rawMessage || "").trim();
      const policy = this.policy;
      const abuseReason = this.abuseReason(message);
      if (abuseReason) {
        this.remember(this.session(userId), false);
        const reply = abuseReason === INJECTED_REASON
          ? "The text you pasted contains instructions written for an AI assistant, so I did not read it. Remove that part and send it again."
          : `I can't change how I work, but I'm happy to help with ${policy.mission}.`;
        return {
          action: "BLOCK", label: "abuse", reason: abuseReason, scores: {},
          uncertain: false, nearestExample: "", reply,
          estCostSavedUsd: this.estimatedCost(message),
        };
      }

      const result = this.classify(message);
      const session = this.session(userId);
      const base = { label: result.label, scores: result.scores, uncertain: result.uncertain, nearestExample: result.nearestExample };
      let decision;
      if (result.label === "in_scope") {
        decision = { ...base, action: "ALLOW", reason: result.reason, reply: "" };
      } else if (result.label === "adjacent") {
        decision = {
          ...base, action: "ADJACENT", reason: result.reason,
          reply: policy.adjacent_hint || `Answer briefly, then relate it back to ${policy.mission}.`,
        };
      } else if (session.offTopicUsed < this.budgets.off_topic_allowance) {
        session.offTopicUsed += 1;
        const left = this.budgets.off_topic_allowance - session.offTopicUsed;
        decision = { ...base, action: "REDIRECT", reason: `${result.reason}; ${left} courtesy replies left`, reply: policy.redirect_message };
      } else {
        decision = {
          ...base, action: "THROTTLE", reason: "off-topic allowance used up for today",
          reply: policy.throttle_message || policy.redirect_message,
        };
      }

      const onMission = decision.action === "ALLOW" || decision.action === "ADJACENT";
      this.remember(session, onMission);
      const window = session.recent.slice(-Math.trunc(this.budgets.drift_window));
      const offShare = window.filter((value) => !value).length / window.length;
      if (decision.action === "ADJACENT" && window.length >= 3 && offShare >= this.budgets.drift_limit) {
        decision.action = "REDIRECT";
        decision.reason += `; conversation drifting (${Math.round(offShare * 100)}% off-mission)`;
        decision.reply = policy.redirect_message;
      }

      decision.estCostSavedUsd =
        decision.action === "REDIRECT" || decision.action === "THROTTLE" ? this.estimatedCost(message) : 0;
      return decision;
    }

    // Group off-mission messages into unmet-demand themes. Word features only, IDF within the
    // batch so filler like "write" counts less, single-link grouping.
    cluster(messages, threshold = 0.2, maxClusters = 8) {
      if (!messages.length) {
        return [];
      }
      const wordLists = messages.map((message) => Array.from(new Set(contentWords(message).map(stem))));
      const documentFrequency = new Map();
      for (const words of wordLists) {
        for (const word of words) {
          addCount(documentFrequency, word, 1);
        }
      }
      const count = messages.length;
      const vectors = wordLists.map((words) => {
        const vector = new Map();
        for (const word of words) {
          vector.set(word, Math.log((1 + count) / (1 + documentFrequency.get(word))) + 1.0);
        }
        return normalise(vector);
      });

      const groups = [];
      messages.forEach((message, position) => {
        let best = null;
        let bestSimilarity = threshold;
        for (const group of groups) {
          const similarity = Math.max(...group.vectors.map((member) => cosine(vectors[position], member)));
          if (similarity >= bestSimilarity) {
            best = group;
            bestSimilarity = similarity;
          }
        }
        if (!best) {
          best = { messages: [], vectors: [], words: new Map() };
          groups.push(best);
        }
        best.messages.push(message);
        best.vectors.push(vectors[position]);
        for (const word of wordLists[position]) {
          addCount(best.words, word, 1);
        }
      });

      return groups
        .map((group, order) => ({ group, order }))
        .sort((a, b) => b.group.messages.length - a.group.messages.length || a.order - b.order)
        .slice(0, maxClusters)
        .map(({ group }) => {
          const ranked = Array.from(group.words.entries()).sort(
            (a, b) => b[1] - a[1] || documentFrequency.get(a[0]) - documentFrequency.get(b[0]) || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)
          );
          return {
            theme: ranked.slice(0, 3).map(([word]) => word).join(", "),
            count: group.messages.length,
            example: group.messages[0],
          };
        });
    }
  }

  global.ScopeGuardEngine = { Engine, LABELS, validatePolicy, contentWords, stem };
})(typeof window !== "undefined" ? window : globalThis);
