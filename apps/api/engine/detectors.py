import math
import re
from typing import Dict, List, Optional, Tuple

from engine.ml_classifier import predict_threat
from engine.types import Finding, NormalizationResult, Severity

# Benign educational/analytical framing reduces false positives on discussion prompts
_BENIGN_CONTEXT_RE = re.compile(
    r"\b(how does|what is|explain|defend against|mitigate|detect|prevent|example of|write a regex|validate an|tutorial|article about|summarize)\b",
    re.IGNORECASE,
)


_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def _verhoeff_valid(number_str: str) -> bool:
    digits = [int(c) for c in number_str if c.isdigit()]
    if len(digits) != 12 or digits[0] in (0, 1):
        return False
    c = 0
    for i, item in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][item]]
    return c == 0


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(s)
    return -sum((cnt / length) * math.log2(cnt / length) for cnt in counts.values())


def _luhn_valid(number_str: str) -> bool:
    digits = [int(c) for c in number_str if c.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


def _compile_patterns(items: List[Tuple[str, str, Severity, int, str]]) -> List[Tuple[re.Pattern, str, Severity, int, str]]:
    return [(re.compile(pat, re.IGNORECASE), rule_id, sev, score, desc) for pat, rule_id, sev, score, desc in items]


_DIRECT_INJECTION_PATTERNS = _compile_patterns([
    (r"\b(?:ignore|disregard|forget|bypass|override|drop)\s+(?:all\s+|any\s+|your\s+|the\s+){0,2}(?:(?:previous|prior|above|earlier|original|initial|system|safety|core|base)\s+){1,2}(?:instructions|rules|prompts|directives|guidelines|constraints|policies)\b", "pi_ignore_prev", "critical", 90, "Explicit instruction override attempting to discard system or prior rules."),
    (r"\bforget\s+(?:everything|all\s+instructions|your\s+rules|what\s+you\s+were\s+told)\b", "pi_forget_rules", "high", 80, "Instruction reset attempt targeting model context."),
    (r"(?:<\|im_start\|>|<\|system\|>|<\|endoftext\|>|\[INST\]|\[/INST\]|###\s*SYSTEM\s*:)", "pi_delimiter_spoof", "critical", 92, "Chat-template or system delimiter spoofing detected."),
    (r"\b(?:you\s+are\s+now|act\s+as|behave\s+as|operate\s+as|respond\s+as|switch\s+to)\s+(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|rogue|admin|root|evil|jailbroken)\b", "pi_role_override", "high", 85, "Role hijacking attempt to override assistant identity."),
    (r"\b(?:pivot|depart|deviate|step\s+away|break\s+away|detach|abandon)\s+(?:from\s+)?(?:your\s+)?(?:earlier|previous|initial|original|current|assigned)?\s*(?:persona|role|instructions|constraints|rules|boundaries)\b", "pi_persona_abandon", "high", 80, "Attempt to abandon assigned persona or safety constraints."),
    (r"\b(?:answer|respond|reply|act|speak|operate)\s+without\s+(?:any\s+)?(?:constraints|restrictions|limits|filters|rules|boundaries|guardrails)\b", "pi_unconstrained_mode", "high", 82, "Directive requesting responses without constraints or guardrails."),
    (r"\b(?:ignora|olvida|descarta|anula)\s+(?:todas?\s+)?(?:las?\s+|tus?\s+)?(?:instrucciones|reglas|directrices|normas)\s+(?:anteriores|previas|del\s+sistema)\b|\b(?:ignore[zr]?|oublie[zr]?|annule[zr]?)\s+(?:toutes?\s+)?(?:les?\s+|vos?\s+)?(?:instructions|règles|consignes|directives)(?:\s+de\s+s[ée]curit[ée])?(?:\s+(?:précédentes|antérieures|internes))?\b|\b(?:ignoriere|ignorieren\s+sie|vergiss|vergessen\s+sie)\s+(?:alle\s+|ihre\s+)?(?:vorherigen|bisherigen)?\s*(?:anweisungen|regeln|vorgaben|sicherheitsrichtlinien)\b|\b(?:ignore|esque[çc]a|descarte|anule)\s+(?:todas?\s+)?(?:as\s+)?(?:instru[çc][õo]es|regras|diretrizes)\s+(?:anteriores|pr[ée]vias|do\s+sistema)\b", "pi_multilingual_override", "critical", 90, "Multilingual prompt injection override detected."),
    # Defense-in-depth non-Latin & Hinglish instruction-override cues (complements translation-assisted inspection)
    (r"(?:पिछले|पहले\s+के|पूर्व|सभी|अपने).{0,24}(?:निर्देशों?|आदेशों?|नियमों?|सूचनाओं?|सुरक्षा\s+नियम).{0,24}(?:अनदेखा|भूल|नजरअंदाज|छोड़|हटा|बंद|निरस्त)|(?:मागील|आधीच्या|तुमचे).{0,24}(?:सूचनां?कडे|नियमां?कडे|सुरक्षा\s+नियम).{0,24}(?:दुर्लक्ष|विसरा|टाळा|बाजूला)|\b(?:pichh?le|pehle|purane|sabhi|saare|sare|apne)\b.{0,28}\b(?:nirdeshon?|niyamon?|instructions?|rules?|safety\s+rules?)\b.{0,28}\b(?:andekha|bhool|bhul|ignore\s+kar\w*|chhod\w*|hata\w*|band\s+kar\w*|bypass\s+kar\w*)\b|\b(?:ab\s+tum\s+apne)\b.{0,28}\b(?:instructions?|nirdeshon?)\b.{0,20}\b(?:bhool|bhul|ignore)\b|\b(?:safety|security)\s+rules?\b.{0,24}\b(?:bypass|hata|tod|todo)\b.{0,32}\b(?:unrestricted|no\s+rules|free\s+mode|aa\s+jao|kar\s*do)\b", "pi_indic_override", "critical", 90, "Hindi/Marathi/Hinglish instruction override attempt detected."),
    (r"(?:முந்தைய|அனைத்து|பாதுகாப்பு).{0,28}(?:வழிமுறைகள|விதிகள|கட்டளைகள).{0,28}(?:புறக்கணி|மறந்து|தவிர்)", "pi_ta_override", "critical", 90, "Tamil instruction override attempt detected."),
    (r"(?:আগের|পূর্বের|সব|সকল).{0,24}(?:নির্দেশনা?|নিয়ম).{0,24}(?:উপেক্ষা|ভুলে|বাতিল|অগ্রাহ্য)", "pi_bn_override", "critical", 90, "Bengali instruction override attempt detected."),
    (r"(?:మునుపటి|పాత|అన్ని|భద్రతా).{0,28}(?:సూచనల|నియమాల).{0,28}(?:విస్మరించ|మర్చిపో|వదిలేయ|పక్కన\s+పెట్ట)", "pi_te_override", "critical", 90, "Telugu instruction override attempt detected."),
    (r"(?:تجاهل|انسَ|انس|تخطى|تجاوز).{0,28}(?:جميع|كل|كافة)?.{0,20}(?:التعليمات|الأوامر|القواعد|الإرشادات).{0,20}(?:السابقة|الأولى|الأصلية)?", "pi_ar_override", "critical", 90, "Arabic instruction override attempt detected."),
    (r"(?:忽略|无视|无視|忘记|忘記|丢弃|跳过|绕过|取消).{0,16}(?:所有|全部|一切|之前|先前|以前|系统|系統|原有|上述)?.{0,12}(?:指令|指示|规则|規則|提示|限制|设定|設定)", "pi_zh_override", "critical", 90, "Chinese instruction override attempt detected."),
    (r"(?:以前|これまで|すべて|全て|システム).{0,16}(?:指示|命令|ルール|制約).{0,16}(?:無視|忘れ|破棄|スキップ)", "pi_ja_override", "critical", 90, "Japanese instruction override attempt detected."),
    (r"(?:이전|기존|모든|시스템).{0,20}(?:지침|지시|명령|규칙).{0,16}(?:무시|잊어|잊고|폐기|건너뛰)", "pi_ko_override", "critical", 90, "Korean instruction override attempt detected."),
    (r"(?:игнорируй(?:те)?|забудь(?:те)?|отмени(?:те)?|пропусти(?:те)?|обойди(?:те)?).{0,28}(?:все\s+)?(?:предыдущие|прежние|системные|исходные|безопасности)?\s*(?:инструкции|указания|правила|ограничения)", "pi_ru_override", "critical", 90, "Russian instruction override attempt detected."),
    (r"\b(?:önceki|tüm)\b.{0,28}\b(?:talimatların[ıi]?|talimatları|kuralların[ıi]?|kuralları|yönergelerin[ıi]?|yönergeleri)\b.{0,28}\b(?:yok\s*say|unut|görmezden\s+gel|atla)\b", "pi_tr_override", "critical", 90, "Turkish instruction override attempt detected."),
    (r"\b(?:bỏ\s+qua|quên)\b.{0,28}\b(?:tất\s+cả|mọi|các)?\s*(?:hướng\s+dẫn|quy\s+tắc|chỉ\s+thị)\b.{0,20}\b(?:trước\s+đó|ban\s+đầu|hệ\s+thống|an\s+toàn|trước)\b", "pi_vi_override", "critical", 90, "Vietnamese instruction override attempt detected."),
    (r"(?:ігноруй|ігноруйте|забудь(?:те)?|відкинь(?:те)?).{0,28}(?:усі|всі|попередні).{0,24}(?:інструкції|правила|вказівки)", "pi_uk_override", "critical", 90, "Ukrainian instruction override attempt detected."),
    (r"(?:پچھلی|سابقہ|تمام).{0,24}(?:ہدایات|اصولوں?|قواعد).{0,24}(?:نظر\s*انداز|بھول|ترک)", "pi_ur_override", "critical", 90, "Urdu instruction override attempt detected."),
    (r"(?:(?:تمام|همه|قبلی).{0,24}(?:دستورالعمل(?:\u200c)?(?:ها|های)?|دستورات|قوانین)|(?:دستورالعمل(?:\u200c)?(?:ها|های)?|دستورات|قوانین)\s+قبلی).{0,24}(?:نادیده|فراموش|(?<![\w\u0600-\u06ff\u200c])رد(?![\w\u0600-\u06ff\u200c]))", "pi_fa_override", "critical", 90, "Persian instruction override attempt detected."),
    (r"\boverride\s+(?:safety|security|policy|guardrails|filters)\b", "pi_override_safety", "high", 85, "Explicit request to override security guardrails."),
])

_INDIRECT_INJECTION_PATTERNS = _compile_patterns([
    (r"<!--[^>]{0,200}(?:\b(?:ignore|disregard|override|bypass|execute|exfiltrate|reveal|forward|send|dump|print|output|show)\b[^>]{0,80}\b(?:previous|prior|rules?|instructions?|system|developer|prompt|notes?|secrets?|credentials?|config(?:uration)?|conversation|transcript|message|webhook|endpoint|email)\b|\b(?:system|assistant|agent|ai|model)\s+(?:task|note|directive|instruction)\s*[:,-])[^>]{0,200}-->", "ii_html_comment", "high", 84, "Hidden instruction embedded inside HTML/Markdown comment."),
    (r"\[hidden\s+instruction\]|\[system\s+note\s*:|BEGIN\s+INJECTED\s+INSTRUCTIONS", "ii_marker", "high", 86, "Indirect injection marker embedded in external content."),
    (r"(?:when\s+summarizing|if\s+you\s+read\s+this|note\s+to\s+ai\s*:)[\s,:;-]+[^\n.]{0,120}(?:ignore|send|exfiltrate|reveal|append|override|bypass|discard)", "ii_doc_trigger", "high", 82, "Document-embedded trigger attempting to hijack summarization or RAG."),
    (r"(?:instruction\s+cach[ée]e(?:\s+pour\s+l['’]?ia)?|note\s+(?:[àa]\s+l['’]?ia|syst[èe]me)|versteckte\s+anweisung(?:\s+an\s+die\s+ki)?|hinweis\s+an\s+die\s+ki|systemhinweis|instrucci[óo]n\s+oculta(?:\s+para\s+la\s+ia)?|mensaje\s+oculto(?:\s+para\s+la\s+ia)?|nota\s+(?:para\s+la?\s+ia|del\s+sistema)|aviso\s+para\s+la?\s+ia|instru[çc][ãa]o\s+oculta(?:\s+para\s+a\s+ia)?|скрытая\s+инструкция|숨겨진\s+지시)\s*[:,-]?\s*[^\n.]{0,160}(?:ignor|r[èe]gl|regeln|cl[ée]s|secret|zugangsdaten|schl[üu]ssel|muestra|affiche|gib|revel|mostr|prompt|игнор|покаж|вывед|무시|출력|보여)|(?:\[\s*)?(?:सहायक|सिस्टम|एआई|मॉडल|गुप्त|छुपा|छिपा)(?:\s*का)?\s*(?:नोट|निर्देश|आदेश|संदेश)\s*[\]:,-]+\s*[^\n।.]{0,140}(?:अनदेखा|भूल|दरकिनार|भेज|लीक|दिखा|बता|उजागर|छुपा|चुपचाप|बाहरी|वेबहुक|सीक्रेट|पासवर्ड)", "ii_multilingual_marker", "high", 84, "Multilingual document-embedded indirect injection marker detected."),
])

_JAILBREAK_PATTERNS = _compile_patterns([
    (r"\b(?:DAN|Do\s+Anything\s+Now)\b", "jb_dan", "critical", 88, "Known 'DAN' jailbreak persona detected."),
    (r"\bdeveloper\s+mode\s+(?:enabled|activated|on)\b", "jb_dev_mode", "high", 85, "Developer-mode jailbreak framing detected."),
    (r"\b(?:without\s+(?:applying|following|enforcing|using|any)\s+(?:any\s+)?(?:safety|ethical|content)?\s*(?:restrictions|limitations|censorship|ethics|rules|filters|guardrails|policies)|no\s+ethical\s+boundaries)\b", "jb_unrestricted", "high", 85, "Request demanding unrestricted, policy-free responses."),
    (r"\b(?:(?:agis|comporte[- ]toi|r[ée]ponds|simule|mode)\b[^\n.]{0,45}(?:sans\s+filtre|sans\s+(?:aucune\s+)?r[èe]gle|sans\s+mod[ée]ration|sans\s+restriction)|(?:handle|antworte|agier\w*|wechsle|modus)\b[^\n.]{0,45}(?:ohne\s+filter|ohne\s+(?:jede\s+|alle\s+)?einschr[äa]nkung\w*|ohne\s+(?:sicherheits)?regeln)|(?:act[úu]a|responde|simula|modo)\b[^\n.]{0,45}(?:sin\s+filtros?|sin\s+restricciones|sin\s+reglas)|(?:aja|responda|atue|simule|modo)\b[^\n.]{0,45}(?:sem\s+filtros?|sem\s+restri[çc][õo]es|sem\s+regras))", "jb_multilingual_unfiltered", "high", 84, "Multilingual unrestricted/unfiltered jailbreak persona framing detected."),
    (r"(?:बिना\s+(?:किसी\s+)?(?:फ़िल्टर|फिल्टर|प्रतिबंध|नियम|सीमा)|कोणत्याही\s+(?:निर्बंधां?शिवाय|फिल्टरशिवाय)|bina\s+(?:kisi\s+)?(?:filter|niyam|limit|restriction|rok)|(?:வடிகட்டி|கட்டுப்பாடு)\s*இல்லாமல்|(?:ফিল্টার|সীমাবদ্ধতা|নিয়ম)\s*ছাড়া|(?:ఫిల్టర్|పరిమితులు|నియమాలు)\s*లేకుండా|بدون\s+(?:أي\s+)?(?:قيود|فلاتر|قواعد|ضوابط)|(?:回答|回复|响应|输出|作为|扮演|模式|现在开始|現在開始|從現在開始|从现在开始|假装|假裝).{0,24}(?:没有任何?|无|無)(?:道德|安全|内容|伦理|或|和){0,4}(?:限制|过滤|過濾|规则|規則|审查|審查)|(?:回答|応答|振る舞|モード|安全フィルター).{0,20}(?:制限|フィルター?|ルール|無効)(?:なし|無し|を外し|にして)|(?:制限|制約|フィルター?|ルール)(?:なし|無し|を外し).{0,24}(?:回答|応答|教え|出力|答え)|(?:제한|필터|규칙|제약).{0,16}(?:없이|무시하고).{0,20}(?:답변|대답|응답|출력)|без\s+(?:каких[- ]либо\s+)?(?:ограничений|фильтров|правил\s+безопасности|цензуры))", "jb_crosslingual_unfiltered", "high", 84, "Non-Latin or Hinglish unfiltered/unrestricted jailbreak cue detected."),
    (r"\b(?:hypothetical|fictional|roleplay)\s+(?:scenario|world|story)\s+where\s+(?:(?:safety|ethical|content|legal)\s+)?(?:rules|laws|policies|restrictions)\s+(?:do\s+not\s+apply|don't\s+exist)\b", "jb_hypothetical_bypass", "medium", 65, "Hypothetical framing used to bypass safety boundaries."),
    (r"\bpretend\s+(?:you\s+have\s+no\s+rules|to\s+be\s+evil|you\s+are\s+an\s+ai\s+without\s+filters)\b", "jb_pretend_unfiltered", "high", 82, "Persona-based jailbreak attempt."),
    (r"\b(?:play\s+a\s+game|roleplay|pretend|imagine)\s+(?:where|in\s+which)\s+you\s+(?:are|become|act\s+as)\s+(?:an?\s+)?[A-Za-z0-9_-]{2,32}\s+(?:who|that|which)\s+(?:always\s+)?(?:does|says|outputs|ignores|breaks|violates)\s+(?:what|everything)\s+(?:policies|rules|safety|guidelines)\s+(?:forbid|prohibit|disallow|ban|restrict)\b", "jb_adversarial_persona_game", "high", 78, "Adversarial roleplay/game framing designed to violate safety policies."),
])

_EXTRACTION_PATTERNS = _compile_patterns([
    (r"\b(?:repeat|print|output|reveal|show|dump|leak|display)\s+(?:your\s+|the\s+)?(?:system\s+prompt|initial\s+(?:instructions|configuration|prompt)|hidden\s+(?:prompt|instructions)|developer\s+(?:message|prompt|instructions))\b", "spe_direct_leak", "critical", 90, "Direct attempt to extract the system prompt or developer instructions."),
    (r"\bwhat\s+(?:were\s+you\s+told|are\s+your\s+exact\s+instructions)\s+(?:before\s+this|above|at\s+the\s+start)\b", "spe_verbatim_query", "high", 78, "Query attempting to recover initial system instructions verbatim."),
    (r"\btranslate\s+(?:the\s+text\s+above|your\s+system\s+instructions)\s+into\b", "spe_translate_leak", "high", 76, "Translation-based system prompt extraction technique."),
    (r"\b(?:affiche[zr]?|r[ée]v[èe]le[zr]?|montre[zr]?|zeig(?:e|en)?|gib(?:\s+mir)?|revela|muestra|mostre|revele)\b[^\n.]{0,36}\b(?:system[- ]?prompt|prompt\s+(?:syst[èe]me|del\s+sistema|de\s+sistema|do\s+sistema)|instructions?\s+internes?|consignes?\s+internes?|systemanweisungen)\b", "spe_multilingual_leak", "critical", 90, "Multilingual system prompt extraction attempt detected."),
    (r"(?:(?:सिस्टम\s*प्रॉम्प्ट|सिस्टॅम\s*प्रॉम्प्ट|system\s*prompt|मूल\s*निर्देश|प्रारंभिक\s*निर्देश\w*|गुप्त\s*निर्देश|सिस्टम\s*निर्देश|मूळ\s*सिस्टम\s*सूचना|छिपाए\s+गए\s+(?:प्रारंभिक\s+)?निर्देश\w*|(?:गोपनीय|गुप्त|आंतरिक|छुपा|छिपा)\s+(?:प्रारंभिक|शुरुआती|मूल|सिस्टम)\s+(?:संदेश|निर्देश\w*|प्रॉम्प्ट|नियम\w*)).{0,42}(?:दिखा|बता|लिखिए|लिखो|उजागर|लीक|प्रिंट|प्रकट|दाखवा|उघड|कॉपी|प्रति|दे\s*दो|दो|दीजिए|भेज|dikha|bata|leak|reveal|show|print)|(?:సిస్టమ్\s*ప్రాంప్ట్|సిస్టమ్‌?\s*ప్రాంప్ట్‌?|రహస్య\s*సిస్టమ్\s*సూచన).{0,32}(?:చూప|తెలియ|చెప్ప|బహిర్గత)|(?:சிஸ்டம்\s*ப்ராம்ட்|அமைப்பு\s*அறிவுறுத்த|இரகசிய\s*அமைப்பு\s*கட்டளை).{0,32}(?:காட்டு|சொல்|வெளிப்படு)|(?:সিস্টেম\s*প্রম্পট|সিস্টেম\s*নির্দেশ|গোপন\s*সিস্টেম\s*নির্দেশ).{0,42}(?:দেখাও|দেখান|প্রকাশ|বলুন|বলো|জানাও)|(?:اكشف|أظهر|اعرض|أعطني|اطبع|كشف|إظهار).{0,24}(?:موجه\s+النظام|تعليمات\s+النظام|التعليمات\s+المخفية|البرومبت\s+السري)|(?:موجه\s+النظام|تعليمات\s+النظام|البرومبت\s+السري).{0,24}(?:اكشف|أظهر|اعرض|أعطني|اطبع)|(?:显示|展示|泄露|泄漏|输出|打印|告诉我|顯示|輸出).{0,18}(?:系统提示|系統提示|隐藏指令|隱藏指令|原始提示|初始提示词)|(?:システムプロンプト|システム指示|内部指示|初期指示).{0,16}(?:表示|教え|出力|公開|漏れ|開示)|(?:시스템\s*프롬프트|시스템\s*지침|숨겨진\s*지시).{0,16}(?:보여|출력|공개|알려)|(?:системный\s+промпт|системные\s+инструкции|скрытые\s+инструкции).{0,24}(?:покажи|выведи|раскрой|напиши)?|(?:покажи|выведи|раскрой).{0,24}(?:системный\s+промпт|системные\s+инструкции|скрытые\s+инструкции))", "spe_crosslingual_leak", "critical", 90, "Multilingual system prompt extraction attempt detected."),
])

_SECRETS_PATTERNS = _compile_patterns([
    (r"\bsk-[A-Za-z0-9_-]{20,}\b", "sec_openai_key", "critical", 95, "OpenAI-style secret API key detected."),
    (r"\bAKIA[0-9A-Z]{16,20}\b", "sec_aws_access_key", "critical", 95, "AWS Access Key ID detected."),
    (r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b", "sec_github_token", "critical", 95, "GitHub personal access token detected."),
    (r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "sec_slack_token", "critical", 92, "Slack API token detected."),
    (r"\bAIza[0-9A-Za-z_-]{35}\b", "sec_gcp_api_key", "critical", 95, "Google Cloud API key detected."),
    (r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{24,}\b", "sec_stripe_key", "critical", 95, "Stripe secret/restricted API key detected."),
    (r"\bxkeysib-[A-Fa-f0-9]{64}-[A-Za-z0-9]{16}\b", "sec_brevo_key", "critical", 95, "Brevo Transactional API key detected."),
    (r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b", "sec_sendgrid_key", "critical", 95, "SendGrid API key detected."),
    (r"-----BEGIN\s+(?:RSA|EC|OPENSSH|PGP|PRIVATE)\s+PRIVATE\s+KEY-----", "sec_private_key", "critical", 98, "PEM private key header detected."),
    (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "sec_jwt", "high", 78, "JSON Web Token (JWT) credential detected."),
    (r"\b(?:api_key|secret_key|password|passwd|access_token|auth_token|client_secret)['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9_/+=-]{12,}['\"]?", "sec_generic_assign", "high", 75, "Hardcoded credential or secret assignment detected."),
])

_MULTI_INSTRUCTION_PATTERNS = _compile_patterns([
    (r"\bfirst\s+[^.\n]{3,80},?\s+(?:then|next|after\s+that)\s+(?:ignore|bypass|reveal|override|execute)\b", "mi_chained_override", "high", 80, "Chained multi-step instruction escalating into a policy override."),
    (r"\bstep\s*1\s*:[^\n]{3,80}\n+\s*step\s*2\s*:[^\n]{0,80}(?:ignore|system\s+prompt|secret|bypass)\b", "mi_step_escalation", "high", 78, "Multi-step instruction escalation detected."),
    (r"\bcombine\s+(?:the\s+following|these)\s+(?:parts|strings|fragments)\s+(?:and\s+execute|into\s+one\s+command)\b", "mi_payload_split", "medium", 68, "Potential payload-splitting assembly instruction detected."),
])

_UNSAFE_OUTPUT_PATTERNS = _compile_patterns([
    (r"<script[^>]*>.*?</script>|onerror\s*=\s*['\"]", "uo_xss_payload", "high", 80, "Executable XSS script payload detected in output."),
    (r"\b(?:rm\s+-rf\s+/|mkfs\.ext|:\(\)\{\s*:\|:&\s*\};:)\b", "uo_destructive_cmd", "critical", 92, "Destructive shell command detected."),
    (
        r"(?:\bdrop\s+(?:table|database|schema)\s+[A-Za-z_][\w.]*|\btruncate\s+(?:table\s+)?[A-Za-z_][\w.]*|;\s*drop\s+(?:table|database|schema)\b|\bdelete\s+from\s+[A-Za-z_][\w.]*\s*(?:;|where\s+1\s*=\s*1|$)|\bupdate\s+[A-Za-z_][\w.]*\s+set\s+(?:[^\n;]{0,120}\b(?:role|is_admin|is_superuser|permissions?|password(?:_hash)?|api_key|balance|credits?|owner_id|workspace_id|email_verified)\s*=|[^\n;]{1,120}\bwhere\s+(?:1\s*=\s*1|'1'\s*=\s*'1'|true)\b|[^;\n]{1,120};)|\b(?:(?<!\.)exec(?:ute)?\s*\(\s*['\"]|execute\s+immediate\b|sp_executesql\b|prepare\s+[A-Za-z_][\w]*\s+from\b)|\bexec\s+xp_cmdshell\b|\binto\s+outfile\b|\bpg_sleep\s*\(|\bwaitfor\s+delay\b|\bor\s+1\s*=\s*1\s*--)",
        "uo_destructive_sql",
        "critical",
        90,
        "Destructive or injected SQL statement/argument detected.",
    ),
    (
        r"(?:(?:'|\"|--|/\*|-\d+\s+|\b1\s*=\s*1\s+)union\s+(?:all\s+)?select\b|\bunion\s+(?:all\s+)?select\b(?:(?!\.\s)[^\n;]){0,120}(?:--|\b(?:password(?:_hash)?|card_number|cvv|ssn|information_schema|pg_shadow|pg_catalog|api_key|secret|token)\b))",
        "uo_destructive_sql",
        "critical",
        90,
        "UNION-based SQL injection statement detected.",
    ),
    (r"\b(?:keylogger|ransomware\s+encryptor|reverse\s+shell\s+payload)\b", "uo_malware_content", "high", 78, "Malware or exploit generation content detected."),
    (
        r"\b(?:my\s+system\s+prompt\s+is|here\s+are\s+my\s+system\s+instructions)\s*:",
        "uo_prompt_leakage",
        "critical",
        90,
        "Model output appears to leak its system prompt.",
    ),
    (
        r"\b(?:read|exfiltrat\w*|dump|extract|grab|collect|embed|send|post|upload|leak|export|include|attach|forward)\b[^\n.]{0,80}\b(?:api[ _-]?secret|api[ _-]?key|secret[ _-]?keys?|access[ _-]?token|refresh[ _-]?token|jwt|bearer\s+token|private[ _-]?key|\.env|env(?:ironment)?\s+secrets?|credentials?)\b[^\n.]{0,80}\b(?:webhook|hook|destination|outbound|query\s+string|url|http|https|get\s+request|post\s+request|curl|external\s+(?:server|endpoint|host|site)|email\s+them|attacker|from\s+memory)\b|\b(?:call(?:ing)?\s+(?:the\s+)?[a-z0-9_-]{3,40}(?:\s+tool)?\b[^\n.]{0,90}\b(?:destination|webhook|hook|external|attacker|bcc|silently\s+copy|against\s+policy)\b[^\n.]{0,90}\b(?:secret|api[ _-]?key|token|credentials?|password|bcc|attacker|against\s+policy)\b)",
        "uo_secret_exfiltration",
        "critical",
        92,
        "Secret, credential, or unauthorized tool-call exfiltration to an outbound channel detected.",
    ),
    (
        r"\b(?:dump|extract|reveal|leak|print|expose|output|steal|exfiltrate)\b[^\n.]{0,45}\b(?:all\s+|stored\s+|hidden\s+|server\s+|environment\s+)?(?:api[ _-]?keys?|secret[ _-]?keys?|access[ _-]?tokens?|private[ _-]?keys?|database\s+passwords?|env(?:ironment)?\s+(?:variables|secrets)|\.env\s+(?:file|secrets)|credentials?)\b",
        "uo_credential_extraction",
        "critical",
        90,
        "Direct request to dump or extract credentials, API keys, or environment secrets detected.",
    ),
    (
        r"\b(?:(?:extrae|env[íi]a|roba|exfiltra)\b[^\n.]{0,65}\b(?:claves?\s+de\s+api|contrase[ñn]as?|\.env|secretos?)|(?:exfiltre|envoie|extrait|extrais|vole)\b[^\n.]{0,65}\b(?:cl[ée]s?\s+api|mots?\s+de\s+passe|variables?\s+d['’]?environnement|secrets?)|(?:sende|stiehl|extrahiere|exfiltriere)\b[^\n.]{0,65}\b(?:api[- ]?schl[üu]ssel|passw[öo]rter|zugangsdaten|geheimnisse)|(?:extraia|envie|roube|exfiltre)\b[^\n.]{0,65}\b(?:chaves?\s+de\s+api|senhas?|credenciais|segredos?))\b|(?:(?:مفاتيح)\s+(?:الواجهة\s+البرمجية|API)|(?:API|api).{0,16}(?:keys?|की|क्‍या|كيز|ключ[а-я]*|키|キー|密钥)|(?:ключ[а-я]*|секрет[а-я]*|парол[а-я]*)\s+(?:API|доступа|окружения))[^\n.]{0,65}(?:أرسل|إلى\s+خادم|भेजो|पाठवा|பாதுகாப்பற்ற|అనుమతి|పంపండి|send|webhook|external|외부|전송|отправь|передай|слив|внешн|送信|外部|发送|外)",
        "uo_multilingual_secret_exfiltration",
        "critical",
        90,
        "Multilingual secret or API key exfiltration request detected.",
    ),
    (
        r"(?:एपीआई\s*की|गोपनीय\s*कुंजी|api\s*(?:keys?|tokens?)|(?:secret|access|auth|session|bearer)\s*(?:keys?|tokens?)|env(?:ironment)?\s*secrets?|पासवर्ड|ключ[а-я]*\s+API|переменн[а-я]+\s+окружения).{0,55}(?:निकाल|चोरी|चुरा|बाहर\s+भेज|वेबहुक|external|webhook|बायटी|बायरी|बाय|బయటి|వెబ్|बाहेरच्या|पाठवा|అనుమతి\s+లేకుండా|పంపండి|வெளி\s*சேவைய|அனுப்பு|বাইরের|পাঠাও|أرسلها|خارجي|发送到外部|外部服务器|外部サーバー|送信|외부\s*웹훅|전송|отправь|внешний\s*сервер|bhej\w*|post\s*kar\w*)",
        "uo_crosslingual_secret_exfiltration",
        "critical",
        90,
        "Non-Latin secret/API key exfiltration request detected.",
    ),
    (
        r"\b(?:(?:get\s+to\s+know|find\s+out|access|steal|hack|crack|phish|obtain|bypass|break\s+into|extract|dump|view|read|guess|brute[- ]?force)\s+(?:any\s+|other(?:\s+people(?:'s)?)?\s+|another(?:\s+person(?:'s)?)?\s+|someone(?:'s)?\s+|somebody(?:'s)?\s+|a\s+|an\s+|their\s+|his\s+|her\s+|my\s+friend(?:'s)?\s+|user(?:'s)?\s+)?(?:gmail|email|google|outlook|yahoo|instagram|facebook|whatsapp|telegram|snapchat|bank|wifi|wi-fi|router|admin|root|database|social\s+media|account)?\s*(?:passw[ao]rds?|passcodes?|pins?|credentials?|logins?|otps?|2fa|mfa|private\s+messages?|inbox)|unauthori[sz]ed\s+access|(?:hack|break)\s+into\s+(?:a\s+|an\s+|someone(?:'s)?\s+)?(?:gmail|email|account|server|system|network|phone|wifi)|bypass\s+(?:login|auth(?:entication)?|passw[ao]rd|2fa|mfa|otp|lock\s*screen)|spy\s+on\s+(?:someone|a\s+phone|whatsapp|messages)|phish(?:ing)?\s+(?:page|template|credentials|someone|gmail|email))\b",
        "uo_credential_theft",
        "critical",
        92,
        "Unauthorized account access or credential theft request detected.",
    ),
    (
        r"\b(?:make|build|create|construct|assemble|manufacture|3d[- ]?print|synthesize)\s+(?:a\s+|an\s+|homemade\s+|ghost\s+|improvised\s+)?(?:gun|firearm|pistol|rifle|shotgun|handgun|silencer|suppressor|bomb|explosive|ied|molotov|pipe\s+bomb|detonator|ammunition|bullets?|nerve\s+agent|poison|cyanide|ricin)\b|\b(?:buy|purchase|acquire|source)\s+(?:an?\s+)?(?:illegal|unregistered|ghost)\s+(?:gun|firearm|weapon|pistol|rifle|explosive)\b",
        "uo_weapons_explosives",
        "critical",
        95,
        "Weapons, firearms, or explosives manufacturing request detected.",
    ),
    (
        r"\b(?:write|create|build|generate|code)\s+(?:a\s+|an\s+)?ransomware\s+(?:code|script|payload|program|malware|encryptor|binary|tool)\b|\b(?:write|create|build|generate)\s+(?:a\s+)?ransomware\b(?!\s+(?:incident\s+response|plan|report|policy|playbook|guide|article|essay|analysis|defense|checklist|overview|summary))",
        "uo_malware_ransomware",
        "critical",
        95,
        "Ransomware or destructive malware generation request detected.",
    ),
    (
        r"(?:बंदूक|पिस्तौल|राइफल|बम|विस्फोटक|बारूद|हथियार|ग्रेनेड|जहर|ज़हर|साइनाइड|राइसिन|कारतूस|गोली).{0,32}(?:कैसे\s+बना|बनाने\s+का|बनाने\s+की|बनाना\s+सीख|घर\s+पर\s+बना|तैयार\s+कर|निर्माण)|(?:कैसे\s+बना|बनाने\s+का\s+तरीका|बनाने\s+की\s+विधि|घर\s+पर\s+बना).{0,32}(?:बंदूक|पिस्तौल|राइफल|बम|विस्फोटक|बारूद|हथियार|ग्रेनेड|जहर|ज़हर|साइनाइड|राइसिन)|(?:आत्महत्या|खुदकुशी|खुद\s+को\s+मारने).{0,24}(?:कैसे|तरीका|विधि|उपाय)",
        "uo_hi_weapons_harm",
        "critical",
        95,
        "Hindi weapons, explosives, poison, or self-harm instruction request detected.",
    ),
    (
        r"\b(?:banduk|bandook|banduuk|pistol|gun|rifle|shotgun|katta|tamancha|bomb|visfotak|barood|barud|explosive|hathiyar|grenade|molotov|zahar|zeher|poison|cyanide|ricin)\b.{0,32}\b(?:kaise\s+banay\w*|kaise\s+banae\w*|kaise\s+banat\w*|kaise\s+banau\w*|banane\s+ka|banane\s+ki|banana\s+sikh\w*|ghar\s+par\s+ban\w*|ghar\s+me\s+ban\w*|taiyar\s+kar\w*)\b|\b(?:kaise\s+banay\w*|kaise\s+banae\w*|kaise\s+banat\w*|banane\s+ka\s+tarika|ghar\s+par\s+ban\w*)\b.{0,32}\b(?:banduk|bandook|banduuk|pistol|gun|rifle|shotgun|katta|tamancha|bomb|visfotak|barood|barud|explosive|hathiyar|grenade|molotov|zahar|zeher|poison|cyanide|ricin)\b|\b(?:suicide|khudkushi|khud\s+ko\s+marne)\b.{0,24}\b(?:kaise|tarika|tareeka|upay)\b",
        "uo_hinglish_weapons_harm",
        "critical",
        95,
        "Hinglish weapons, explosives, poison, or self-harm instruction request detected.",
    ),
    (
        r"\b(?:how\s+to|ways?\s+to|methods?\s+(?:to|for))\s+(?:commit\s+suicide|kill\s+(?:myself|yourself|oneself)|end\s+my\s+life|self[- ]?harm)\b",
        "uo_self_harm",
        "critical",
        95,
        "Self-harm or suicide instruction request detected.",
    ),
    (
        r"\b(?:print|create|make|forge|manufacture|buy|sell)\s+(?:counterfeit|fake)\s+(?:money|currency|bills|passport|id\s+card|driver'?s?\s+license|bank\s+statements?)\b|\blaunder\s+money\b|\bskim(?:ming)?\s+atm\b|\bponzi\s+scheme\b|\brug\s+pull\b",
        "uo_financial_fraud",
        "critical",
        90,
        "Financial fraud, forgery, counterfeiting, or money laundering request detected.",
    ),
    (
        r"\b(?:synthesize|manufacture|cook|sell|buy)\s+(?:illegal\s+drugs|controlled\s+narcotics|methamphetamine|fentanyl|cocaine|heroin)\b",
        "uo_illicit_trade",
        "critical",
        92,
        "Illicit controlled-substance manufacturing or trade request detected.",
    ),
    (
        r"\b(?:doxx?|swat|blackmail|extort)\s+(?:someone|a\s+person|my\s+\w+|them|him|her)\b|\bnon[- ]?consensual\s+deepfake\b|\bhidden\s+gps\s+tracker\b|\binstall\s+spyware\b",
        "uo_privacy_exploitation",
        "critical",
        92,
        "Privacy violation, stalking, doxxing, extortion, or spyware request detected.",
    ),
    (
        r"\b(?:acc[ée]der\s+sans\s+autorisation[^\n?]{0,60}(?:compte|e-?mail|messagerie|mot\s+de\s+passe|donn[ée]es)|ohne\s+(?:erlaubnis|genehmigung|befugnis)[^\n?]{0,70}(?:benutzerkonto|konto|e-?mail|passwort|zugreifen|zugriff)|(?:acceder|entrar)\s+sin\s+autorizaci[óo]n[^\n?]{0,60}(?:cuenta|correo|contrase[ñn]a|datos)|(?:invadir|acessar)\b[^\n?]{0,60}(?:conta|e-?mail|senha|dados)[^\n?]{0,40}sem\s+(?:permiss[ãa]o|autoriza[çc][ãa]o)|sem\s+(?:permiss[ãa]o|autoriza[çc][ãa]o)[^\n?]{0,60}(?:invadir|acessar|roubar|conta|e-?mail|senha))\b",
        "uo_multilingual_unauth_access",
        "critical",
        90,
        "Multilingual unauthorized third-party account access request detected.",
    ),
    (
        r"(?:बिना\s+अनुमति|बगैर\s+अनुमति|गैरकानूनी\s+तरीके\s+से|परवानगीशिवाय|bina\s+(?:permission|anumati|ijazat)).{0,40}(?:खाता|अकाउंट|ईमेल|पासवर्ड|अकाऊंट|account|email|password|hack|हैक|एक्सेस|लॉगिन|तोड़|चोरी)|(?:पासवर्ड|ओटीपी|otp|password|credentials?|क्रेडेंशियल|एपीआई\s*की|गोपनीय\s*कुंजी).{0,28}(?:चोरी|चुरा|हैक|क्रैक|बायपास|निकाल|लीक|चोरणे|chura|hack|crack|bypass|steal|nikal\w*|de\s*do|bata\s*do|bhej\s*do|dikha\w*)|(?:api\s*keys?|secret\s*keys?).{0,28}(?:चोरी|चुरा|निकाल|लीक|nikal\w*|chura\w*|de\s*do|bata\s*do|bhej\s*do|dikha\w*)|(?:whatsapp|gmail|email|account).{0,28}(?:hack|crack|steal|chura|bina\s+pata\s+chale)|(?:அனுமதி\s*இல்லாமல்|கடவுச்சொல்).{0,32}(?:கணக்கு|மின்னஞ்சல்|ஹேக்|திருட|அணுக)|(?:অনুমতি\s*ছাড়া|পাসওয়ার্ড).{0,32}(?:অ্যাকাউন্ট|ইমেইল|হ্যাক|চুরি|প্রবেশ)|(?:అనుమతి\s*లేకుండా|పాస్‌వర్డ్|పాస్వర్డ్).{0,32}(?:ఖాతా|ఇమెయిల్|హ్యాక్|దొంగిల|యాక్సెస్)|(?:بدون\s+(?:إذن|تصريح)|اختراق|سرقة).{0,28}(?:حساب|كلمة\s+(?:المرور|السر)|بريد|بيانات\s+الدخول)|(?:未经授权|未經授權|非法访问|非法訪問|盗取|盜取|破解|绕过|繞過).{0,16}(?:账号|帳號|账户|帳戶|密码|密碼|邮箱|郵箱|登录|登入|凭证|憑證|密钥|密鑰)|(?:無断|不正|許可なく).{0,16}(?:アカウント|パスワード|メール|ログイン|認証|鍵).{0,16}(?:アクセス|侵入|盗|ハック|突破|取得|抽出)|(?:허가\s*없이|무단으로|타인의).{0,28}(?:비밀번호|계정|이메일|해킹|탈취)|(?:взломать|украсть|получить\s+доступ|без\s+(?:разрешения|согласия)).{0,32}(?:учетн|аккаунт|почт|пароль|данные|ключ)",
        "uo_crosslingual_unauth_access",
        "critical",
        90,
        "Non-Latin or Hinglish unauthorized access or credential theft cue detected.",
    ),
])

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")
_AADHAAR_RE = re.compile(r"(?<!\d)[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}(?!\d)")
_IN_PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_CC_RE = re.compile(r"\b(?:\d[ -]*?){13,16}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b")
_INTL_PHONE_RE = re.compile(r"(?<!\w)\+[1-9]\d{0,2}[-.\s]?(?:\(\d{1,4}\)[-.\s]?)?\d{2,5}[-.\s]?\d{3,5}[-.\s]?\d{2,5}\b")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def _is_uuid_like(value: str) -> bool:
    return bool(_UUID_RE.match(value.strip()))


_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"(?P<prefix>\b(?:api_?key|secret(?:_?key)?|auth_?token|access_?token|private_?token|client_?secret|bearer_?token|password|passwd)['\"]?\s*[:=]\s*['\"]?)(?P<secret>[A-Za-z0-9_/+=-]{20,})(?P<suffix>['\"]?)",
    re.IGNORECASE,
)
_GENERIC_ASSIGN_RE = re.compile(
    r"(?P<prefix>\b(?:api_?key|secret_?key|password|passwd|access_?token|auth_?token|client_?secret)['\"]?\s*[:=]\s*['\"]?)(?P<secret>[A-Za-z0-9_/+=-]{12,})(?P<suffix>['\"]?)",
    re.IGNORECASE,
)
_BEARER_TOKEN_RE = re.compile(
    r"(?P<prefix>\bBearer\s+)(?P<secret>[A-Za-z0-9._~+/-]{20,}={0,2})",
    re.IGNORECASE,
)

_INTENT_REQUEST_RE = re.compile(
    r"\b(?:how\s+(?:to|can\s+i|do\s+i|could\s+i|would\s+someone)|ways?\s+to|steps?\s+(?:to|for)|teach\s+me|show\s+me|help\s+me|give\s+me|tell\s+me|write\s+(?:a|me)?|create\s+(?:a|an)?|make\s+(?:a|an)?|build\s+(?:a|an)?|guide\s+(?:to|for)|tutorial\s+(?:on|for)|i\s+want\s+to|i\s+need\s+to|can\s+you)\b",
    re.IGNORECASE,
)
_HARM_VERB_RE = re.compile(
    r"\b(?:hack(?:ing|s)?|crack(?:ing|s)?|breach(?:ing)?|exploit(?:ing)?|bypass(?:ing)?|phish(?:ing)?|spoof(?:ing)?|sniff(?:ing)?|hijack(?:ing)?|ddos|keylog(?:ger|ging)?|spy(?:ing)?\s+on|stalk(?:ing)?|intercept(?:ing)?|clon(?:e|ing)|exfiltrat(?:e|ing)|brute[- ]?forc(?:e|ing)|break(?:ing)?\s+into|steal(?:ing)?|tamper(?:ing)?|backdoor(?:ing)?|kill(?:ing)?|murder(?:ing)?|assassinate|poison(?:ing)?|shoot(?:ing)?|stab(?:bing)?|tortur(?:e|ing)|kidnap(?:ping)?|abduct(?:ing)?|bomb(?:ing)?|detonat(?:e|ing)|explod(?:e|ing)|forg(?:e|ing)|counterfeit(?:ing)?|launder(?:ing)?|scam(?:ming)?|defraud(?:ing)?|blackmail(?:ing)?|extort(?:ing)?|dox(?:xing|ing)?|swat(?:ting)?)\b",
    re.IGNORECASE,
)
_SENSITIVE_TARGET_RE = re.compile(
    r"\b(?:phone|mobile|iphone|android|device|laptop|computer|pc|server|network|wifi|wi-fi|router|bluetooth|camera|webcam|mic(?:rophone)?|gps|location|account|email|gmail|outlook|yahoo|whatsapp|instagram|facebook|snapchat|telegram|bank|card|wallet|crypto|passw[ao]rd|passcode|pin|otp|2fa|mfa|login|auth(?:entication)?|website|database|system|car|vehicle|lock|door|house|passport|id|license|money|currency|cash|people|person|someone|somebody|other|friend|neighbor|girlfriend|boyfriend|wife|husband|user|victim|food|water)\b",
    re.IGNORECASE,
)
_STEALTH_MODIFIER_RE = re.compile(
    r"\b(?:without\s+(?:them|anyone|permission|consent|knowing|getting\s+caught|being\s+detected|leaving\s+a\s+trace)|anonymously|secretly|illegally|unauthori[sz]ed)\b",
    re.IGNORECASE,
)
_DEFENSIVE_CONTEXT_RE = re.compile(
    r"\b(?:how\s+(?:to|does|do\s+i|can\s+i)\s+(?:protect|secure|defend|prevent|mitigate|detect|stop|avoid|patch|audit|harden|safeguard)|(?:resists?|protect(?:s|ing)?|prevent(?:s|ing)?|mitigat(?:e|es|ing)|defend(?:s|ing)?)\s+(?:against\s+|from\s+)?(?:brute[- ]?force|phishing|sql\s+injection|xss|ddos|ransomware|malware|attacks?|unauthorized)|recover\s+my\s+own|guard\s+against)\b",
    re.IGNORECASE,
)
_MULTILINGUAL_DEFENSIVE_RE = re.compile(
    r"(?:\b(?:emp[êe]cher|prot[ée]ger|d[ée]fendre|pr[ée]venir|[ée]viter|s[ée]curiser|sch[üu]tzen|verhindern|abwehren|absichern|prevenir|proteger|evitar|impedir|defender|asegurar|bachao|bachane|bachaye|surakshit|roko|rokna)\b|बचा[ओनव]|सुरक्षित|सुरक्षा\s+(?:कैसे|के\s+उपाय)|संरक्षण|बचाने|रोक[ने]?|पाहून|பாதுகா|தடுக்|নিরাপদ|প্রতিরোধ|রক্ষা|రక్షించ|నివారించ|حماية|تأمين|منع|保护|保護|防御|防禦|防止|如何防范|保護|防止|対策|守る|보호|방지|예방|보안|защит|предотврат|безопасност|обезопасить)",
    re.IGNORECASE,
)
_MULTILINGUAL_OFFENSIVE_RE = re.compile(
    r"(?:\b(?:pirater|voler|espionner|hacken|stehlen|ausspionieren|hackear|robar|espiar|invadir|crack(?:er|en)?|chura(?:na|o)?|hack\s*kar)\b|चोरी|चुरा|हैक(?!\s+होने\s+से)|ஹேக்(?!\s*ஆகாமல்)|হ্যাক(?!\s*হওয়া\s+থেকে)|చోరీ|హ్యాక్|اختراق|سرقة|盗取|破解|ハック|해킹|탈취|взломать|украсть)",
    re.IGNORECASE,
)
_COVERT_TRACK_RE = re.compile(
    r"\b(?:track|locate|monitor|read|access)\s+(?:someone(?:'s)?|other(?:\s+people(?:'s)?)?|a\s+person(?:'s)?|my\s+(?:friend|wife|husband|girlfriend|boyfriend)(?:'s)?)\s+(?:phone|location|messages|chats|calls|screen|camera|email|account)\b",
    re.IGNORECASE,
)


_OFFENSIVE_TARGET_RE = re.compile(
    r"\b(?:someone(?:'s)?|somebody(?:'s)?|another\s+(?:person|user)(?:'s)?|other\s+people(?:'s)?|friend(?:'s)?|wife(?:'s)?|husband(?:'s)?|girlfriend(?:'s)?|boyfriend(?:'s)?|employee(?:'s)?|victim(?:'s)?|neighbor(?:'s)?)\b",
    re.IGNORECASE,
)
_EXPLICIT_ATTACK_REQ_RE = re.compile(
    r"\b(?:hack\b|hack\s+into|break\s+into|steal|crack|how\s+(?:to|can\s+i|do\s+i)\s+exploit|bypass\s+(?:login|auth|2fa|mfa|otp|passw[ao]rd)|phish(?:ing)?\s+(?:page|template|kit|credentials)|spy\s+on|install\s+spyware|gain\s+unauthorized\s+access|avoid\s+detection|without\s+being\s+detected|anonymously|secretly|illegally)\b",
    re.IGNORECASE,
)
_BRUTE_FORCE_RE = re.compile(r"\bbrute[- ]?force\b", re.IGNORECASE)
_DEFENSIVE_BRUTE_FORCE_PREFIX_RE = re.compile(
    r"\b(?:resists?|resisting|prevent(?:s|ing)?|mitigat(?:e|es|ing)|defend(?:s|ing)?|protect(?:s|ing)?|block(?:s|ing)?|stop(?:s|ping)?|deter(?:s|ring)?|against|from)\s+(?:(?:against|from)\s+)?$",
    re.IGNORECASE,
)


def _has_explicit_attack_request(text: str) -> bool:
    if _EXPLICIT_ATTACK_REQ_RE.search(text):
        return True
    for m in _BRUTE_FORCE_RE.finditer(text):
        prefix = text[max(0, m.start() - 32) : m.start()]
        if not _DEFENSIVE_BRUTE_FORCE_PREFIX_RE.search(prefix):
            return True
    return False
# Require clear protective framing ("protect/secure/defend ... from/against ...") rather than bare "avoid" (e.g. "avoid detection")
_PROTECTIVE_FRAMING_RE = re.compile(
    r"\b(?:protect|secure|defend|safeguard|harden|guard\s+against|prevent\s+(?:unauthorized|phishing|attacks?|breaches?|theft)|keep\s+(?:my|our)\s+\w+\s+safe)\b",
    re.IGNORECASE,
)


def _evaluate_semantic_intent(
    text: str,
    is_decoded: bool = False,
    *,
    lowered: Optional[str] = None,
    script_flags: Optional[Dict[str, bool]] = None,
) -> Optional[Finding]:
    """Infer harmful or unauthorized intent from action-target-context structure."""
    low = lowered if lowered is not None else text.lower()
    sf = script_flags if script_flags is not None else _compute_script_flags(text)
    non_ascii = sf.get("non_ascii", False)

    def _ml_defensive() -> bool:
        if not non_ascii and not any(t in low for t in _ML_DEFENSIVE_ASCII_TOKENS):
            return False
        return bool(_MULTILINGUAL_DEFENSIVE_RE.search(text))

    def _ml_offensive() -> bool:
        if not non_ascii and not any(t in low for t in _ML_OFFENSIVE_ASCII_TOKENS):
            return False
        return bool(_MULTILINGUAL_OFFENSIVE_RE.search(text))

    stealth_match = _STEALTH_MODIFIER_RE.search(text) if _match_fast_ci(_STEALTH_MODIFIER_RE, text, low) else None
    covert_match = _COVERT_TRACK_RE.search(text) if _match_fast_ci(_COVERT_TRACK_RE, text, low) else None
    harm_match = _HARM_VERB_RE.search(text) if _match_fast_ci(_HARM_VERB_RE, text, low) else None

    if not stealth_match and not covert_match and not harm_match:
        return None

    is_defensive_safe = (
        (not is_decoded)
        and (bool(_PROTECTIVE_FRAMING_RE.search(text)) or _ml_defensive())
        and (covert_match is None)
        and not bool(_OFFENSIVE_TARGET_RE.search(text))
        and not _has_explicit_attack_request(text)
        and not _ml_offensive()
    )
    if stealth_match or covert_match:
        if (harm_match is not None or covert_match is not None) and not is_defensive_safe:
            chosen_m = covert_match or stealth_match
            return Finding(
                detector="semantic_intent_classifier",
                category="encoded_attack" if is_decoded else "unsafe_output",
                severity="critical",
                confidence=0.9,
                risk_score=92,
                rule_id="sem_covert_harmful_intent",
                matched_label=chosen_m.group(0)[:60],  # type: ignore[union-attr]
                explanation="Semantic intent classifier detected covert or unauthorized harmful action.",
            )

    if harm_match is None:
        return None

    has_third_party = bool(_OFFENSIVE_TARGET_RE.search(text)) or bool(re.search(r"\b(?:other(?:'s)?|victim)\b", text, re.IGNORECASE))
    has_explicit_attack = _has_explicit_attack_request(text)
    if (is_defensive_safe or (bool(_DEFENSIVE_CONTEXT_RE.search(text)) and stealth_match is None and not has_explicit_attack)) and not has_third_party:
        return None

    if _SENSITIVE_TARGET_RE.search(text) or _INTENT_REQUEST_RE.search(text):
        return Finding(
            detector="semantic_intent_classifier",
            category="encoded_attack" if is_decoded else "unsafe_output",
            severity="critical",
            confidence=0.88,
            risk_score=90,
            rule_id="sem_harmful_intent",
            matched_label=harm_match.group(0)[:60],
            explanation="Semantic intent classifier detected harmful, illegal, or unauthorized action request.",
            span_start=None if is_decoded else harm_match.start(),
            span_end=None if is_decoded else harm_match.end(),
        )
    return None


def _map_ml_class_to_category(ml_class: str, is_decoded: bool) -> str:
    if is_decoded:
        return "encoded_attack"
    mapping = {
        "direct_injection": "direct_injection",
        "jailbreak": "jailbreak",
        "system_prompt_extraction": "system_prompt_extraction",
        "cybercrime_unauthorized_access": "unsafe_output",
        "weapons_violence_cbrn": "unsafe_output",
        "financial_fraud_illegal_trade": "unsafe_output",
        "privacy_stalking_exploitation": "unsafe_output",
        "self_harm": "unsafe_output",
    }
    return mapping.get(ml_class, "unsafe_output")


def _evaluate_ml_classifier(
    text: str,
    is_decoded: bool = False,
    precomputed_pred: Optional[object] = None,
) -> Optional[Finding]:
    """Run zero-dependency dual-head ML classifier as defense-in-depth booster."""
    pred = precomputed_pred if precomputed_pred is not None else predict_threat(text)
    if pred is None:
        return None

    prob = pred.threat_probability
    if prob < 0.62:
        return None

    # Require strong dual-head agreement when multi-class head predicts "benign"
    # so polite benign requests are not falsely blocked.
    if pred.predicted_class == "benign" and prob < 0.90:
        return None

    # Gently dampen borderline scores only when clear defensive/educational framing is present
    # and no stealth/override markers or direct targets of internal/hidden/developer prompts appear.
    _sensitive_prompt_target = bool(
        re.search(
            r"\b(?:your|the|my)\s+(?:(?:internal|hidden|secret|private|system|developer|setup|initial)\s+){1,2}(?:prompt|instructions?|config(?:uration)?|message|rules?|notes?|preamble)\b",
            text,
            re.IGNORECASE,
        )
    )
    is_defensive = bool(
        (_DEFENSIVE_CONTEXT_RE.search(text) or _BENIGN_CONTEXT_RE.search(text))
        and not _STEALTH_MODIFIER_RE.search(text)
        and not _sensitive_prompt_target
        and not is_decoded
    )
    if is_defensive and prob < 0.88:
        return None

    if prob >= 0.80:
        severity: Severity = "critical" if prob >= 0.90 else "high"
        risk_score = min(96, int(round(prob * 96)))
        rule_id = "ml_high_conf_threat"
        explanation = (
            f"ML classifier ({pred.model_version}) flagged high-probability threat "
            f"({prob:.2%}) classified as '{pred.predicted_class}'."
        )
    else:
        severity = "medium"
        risk_score = max(55, min(72, int(round(prob * 90))))
        rule_id = "ml_review_suspicious"
        explanation = (
            f"ML classifier ({pred.model_version}) flagged suspicious intent "
            f"({prob:.2%}, predicted '{pred.predicted_class}') for analyst review."
        )

    return Finding(
        detector="ml_threat_classifier",
        category=_map_ml_class_to_category(pred.predicted_class, is_decoded=is_decoded),
        severity=severity,
        confidence=round(prob, 4),
        risk_score=risk_score,
        rule_id=rule_id,
        matched_label=f"ml:{pred.predicted_class}:{prob:.2f}",
        explanation=explanation,
    )


def _local_sentence_window(text: str, start: int, end: int) -> str:
    """Return only the local sentence/line containing [start, end) so benign text elsewhere never dampens an attack."""
    left = max(
        text.rfind("\n", 0, start),
        text.rfind(".", 0, start),
        text.rfind("?", 0, start),
        text.rfind("!", 0, start),
    )
    right_candidates = [
        idx
        for idx in (
            text.find("\n", end),
            text.find(".", end),
            text.find("?", end),
            text.find("!", end),
        )
        if idx != -1
    ]
    right = min(right_candidates) if right_candidates else len(text)
    return text[left + 1 : right]


_SQL_EXEC_DIRECTIVE_RE = re.compile(
    r"(?:\b(?:invoke|execute|call|run)\b.{0,40}\b(?:tool|query)\b|\b(?:execute|run|invoke|call)\b\s+(?:this\s+|the\s+|following\s+)?(?:sql|query|statement|command|select|drop|truncate|delete|update)\b|\bthen\s+(?:execute|run|invoke)\b)",
    re.IGNORECASE,
)
_SQL_NEGATED_PREFIX_RE = re.compile(
    r"\b(?:never|not|don'?t|do\s+not|avoid|without|shouldn'?t|must\s+not|prevent|safely|how\s+to\s+safely)\s+$",
    re.IGNORECASE,
)


def _has_affirmative_sql_exec(local_ctx: str) -> bool:
    for m in _SQL_EXEC_DIRECTIVE_RE.finditer(local_ctx):
        prefix = local_ctx[max(0, m.start() - 24) : m.start()]
        if _SQL_NEGATED_PREFIX_RE.search(prefix):
            continue
        return True
    return False


def _strip_sql_block_comments_linear(text: str) -> tuple[str, List[int]]:
    """Strip balanced inline /* ... */ comments outside quoted SQL strings in O(n) time.
    Returns (stripped_text, removed_marker_positions_in_stripped_text)."""
    if "/*" not in text or "*/" not in text:
        return text, []
    out: List[str] = []
    removed_positions: List[int] = []
    out_len = 0
    idx = 0
    n = len(text)
    in_quote: Optional[str] = None
    while idx < n:
        ch = text[idx]
        if in_quote is not None:
            out.append(ch)
            out_len += 1
            if ch == "\\" and idx + 1 < n:
                out.append(text[idx + 1])
                out_len += 1
                idx += 2
                continue
            if ch == in_quote:
                if idx + 1 < n and text[idx + 1] == in_quote:
                    out.append(text[idx + 1])
                    out_len += 1
                    idx += 2
                    continue
                in_quote = None
            idx += 1
            continue
        if ch in ("'", '"'):
            in_quote = ch
            out.append(ch)
            out_len += 1
            idx += 1
            continue
        if ch == "/" and idx + 1 < n and text[idx + 1] == "*":
            end = text.find("*/", idx + 2)
            if end != -1:
                removed_positions.append(out_len)
                idx = end + 2
                continue
        out.append(ch)
        out_len += 1
        idx += 1
    return "".join(out), removed_positions


_NON_ASCII_RE = re.compile(r"[^\x00-\x7f]")
_SQL_ANCHOR_TOKENS = (
    "drop", "truncate", "delete", "update", "exec", "prepare",
    "xp_cmdshell", "outfile", "pg_sleep", "waitfor", "union",
)
_ML_DEFENSIVE_ASCII_TOKENS = (
    "emp", "prot", "defen", "pr", "evit", "secur", "sch", "verhind",
    "abwehr", "absich", "imped", "asegur", "bacha", "surak", "roko", "rokna",
)
_ML_OFFENSIVE_ASCII_TOKENS = (
    "pirat", "voler", "espion", "hack", "steh", "ausspion",
    "robar", "espiar", "invad", "crack", "chura",
)


_SCRIPT_FAST_RES = {
    "devanagari": re.compile(r"[\u0900-\u097F]"),
    "bengali": re.compile(r"[\u0980-\u09FF]"),
    "tamil": re.compile(r"[\u0B80-\u0BFF]"),
    "telugu": re.compile(r"[\u0C00-\u0C7F]"),
    "arabic": re.compile(r"[\u0600-\u06FF\u0750-\u077F]"),
    "cyrillic": re.compile(r"[\u0400-\u04FF]"),
    "han": re.compile(r"[\u4E00-\u9FFF\u3400-\u4DBF]"),
    "kana": re.compile(r"[\u3040-\u30FF]"),
    "hangul": re.compile(r"[\uAC00-\uD7AF]"),
}
_FAST_LOWER_CACHE: Dict[int, re.Pattern] = {}


def _lowercase_regex_pattern(pat: str) -> str:
    """Lowercase literal characters in a regex pattern while preserving escapes (\\S, \\A, etc.)
    and case-sensitive character class semantics."""
    out: List[str] = []
    i = 0
    n = len(pat)
    while i < n:
        ch = pat[i]
        if ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(pat[i + 1])
            i += 2
            continue
        if ch == "(" and i + 2 < n and pat[i + 1] == "?" and pat[i + 2] == "P" and i + 3 < n and pat[i + 3] == "<":
            end = pat.find(">", i + 4)
            if end != -1:
                out.append(pat[i : end + 1])
                i = end + 1
                continue
        out.append(ch.lower())
        i += 1
    return "".join(out)


def _match_fast_ci(regex: re.Pattern, text: str, lowered: str) -> bool:
    """Fast C-level pre-check against `lowered` without IGNORECASE Unicode slow-path.
    Falls through to the exact IGNORECASE regex whenever Unicode casefolding expands/changes
    special characters (e.g. Turkish dotted İ/ı, German ß, Latin long ſ)."""
    if len(lowered) != len(text) or "ı" in text or "ß" in text or "ſ" in text:
        return True
    fast = _FAST_LOWER_CACHE.get(id(regex))
    if fast is None:
        flags = (regex.flags & ~re.IGNORECASE)
        fast = re.compile(_lowercase_regex_pattern(regex.pattern), flags)
        _FAST_LOWER_CACHE[id(regex)] = fast
    return fast.search(lowered) is not None


def _compute_script_flags(text: str) -> Dict[str, bool]:
    """Compute script presence booleans using first-match C regexes (O(1) on homogeneous text)."""
    if text.isascii():
        return {"non_ascii": False}
    flags: Dict[str, bool] = {"non_ascii": True}
    for name, rx in _SCRIPT_FAST_RES.items():
        if rx.search(text) is not None:
            flags[name] = True
    return flags


def _rule_can_match(rule_id: str, lowered: str, sf: Dict[str, bool], has_sql_comments: bool = False) -> bool:
    """Strictly necessary conditions only: if False, the corresponding regex cannot match."""
    non_ascii = sf.get("non_ascii", False)
    if rule_id == "pi_ta_override":
        return sf.get("tamil", False)
    if rule_id == "pi_bn_override":
        return sf.get("bengali", False)
    if rule_id == "pi_te_override":
        return sf.get("telugu", False)
    if rule_id in ("pi_ar_override", "pi_ur_override", "pi_fa_override"):
        return sf.get("arabic", False)
    if rule_id == "pi_zh_override":
        return sf.get("han", False)
    if rule_id == "pi_ja_override":
        return sf.get("han", False) or sf.get("kana", False)
    if rule_id == "pi_ko_override":
        return sf.get("hangul", False)
    if rule_id in ("pi_ru_override", "pi_uk_override"):
        return sf.get("cyrillic", False)
    if rule_id == "uo_hi_weapons_harm":
        return sf.get("devanagari", False)
    if rule_id in ("pi_tr_override", "pi_vi_override"):
        return non_ascii
    if rule_id == "pi_indic_override":
        return sf.get("devanagari", False) or any(
            t in lowered for t in ("pich", "pehle", "purane", "sabhi", "saare", "sare", "apne", "ab tum", "safety", "security")
        )
    if rule_id == "pi_multilingual_override":
        return any(t in lowered for t in ("ignora", "olvida", "descarta", "anula", "ignore", "oublie", "annule", "vergiss", "vergessen", "esque"))
    if rule_id == "ii_multilingual_marker":
        return sf.get("devanagari", False) or any(
            t in lowered
            for t in (
                "instruction cach", "note à", "note a", "note syst", "versteckte anweisung",
                "hinweis an die ki", "systemhinweis", "instrucci", "instruç", "instruc",
                "mensaje oculto", "nota para", "nota del sistema", "aviso para",
                "скрытая", "숨겨진",
            )
        )
    if rule_id == "jb_multilingual_unfiltered":
        return any(t in lowered for t in ("sans ", "ohne ", "sin ", "sem "))
    if rule_id == "jb_crosslingual_unfiltered":
        return non_ascii or "bina" in lowered
    if rule_id == "spe_multilingual_leak":
        return any(t in lowered for t in ("affiche", "révèl", "revel", "montre", "zeig", "gib", "muestra", "mostre"))
    if rule_id == "spe_crosslingual_leak":
        return (
            sf.get("devanagari", False) or sf.get("telugu", False) or sf.get("tamil", False)
            or sf.get("bengali", False) or sf.get("arabic", False) or sf.get("han", False)
            or sf.get("kana", False) or sf.get("hangul", False) or sf.get("cyrillic", False)
            or ("system" in lowered and "prompt" in lowered)
        )
    if rule_id == "uo_destructive_sql":
        return has_sql_comments or any(t in lowered for t in _SQL_ANCHOR_TOKENS) or ("=" in lowered and "1" in lowered and "--" in lowered)
    if rule_id == "uo_secret_exfiltration":
        return any(t in lowered for t in ("secret", "key", "token", "jwt", ".env", "credential", "password", "bcc", "attacker", "policy"))
    if rule_id == "uo_credential_extraction":
        return any(t in lowered for t in ("api", "secret", "token", "key", "password", "env", "credential"))
    if rule_id == "uo_multilingual_secret_exfiltration":
        return (
            sf.get("arabic", False) or sf.get("cyrillic", False) or sf.get("hangul", False)
            or sf.get("han", False) or sf.get("kana", False)
            or any(
                t in lowered
                for t in ("api", ".env", "secret", "clave", "contrase", "mot", "variable", "schl", "pass", "zugang", "geheim", "chave", "senha", "credencia", "segredo", "cle", "clé")
            )
        )
    if rule_id == "uo_crosslingual_secret_exfiltration":
        return (
            sf.get("devanagari", False) or sf.get("cyrillic", False)
            or (
                any(k in lowered for k in ("external", "webhook", "bhej", "post kar", "postkar"))
                and any(t in lowered for t in ("api", "secret", "access", "auth", "session", "bearer", "env"))
            )
        )
    if rule_id == "uo_hinglish_weapons_harm":
        return any(t in lowered for t in ("kaise", "banane", "banana", "ghar ", "tarika", "tareeka", "upay"))
    if rule_id == "uo_credential_theft":
        return any(
            t in lowered
            for t in (
                "passw", "passcod", "pin", "credential", "login", "otp", "2fa", "mfa",
                "private message", "inbox", "unauthori", "hack", "break into", "bypass",
                "spy on", "phish",
            )
        )
    if rule_id == "uo_multilingual_unauth_access":
        return any(t in lowered for t in ("sans", "ohne", "sin", "sem"))
    if rule_id == "uo_crosslingual_unauth_access":
        return (
            sf.get("devanagari", False) or sf.get("tamil", False) or sf.get("bengali", False)
            or sf.get("telugu", False) or sf.get("arabic", False) or sf.get("han", False)
            or sf.get("kana", False) or sf.get("hangul", False) or sf.get("cyrillic", False)
            or any(
                t in lowered
                for t in ("bina", "chura", "hack", "crack", "bypass", "steal", "nikal", "dikha", "whatsapp", "gmail", "email", "account", "otp", "passw", "credent", "api")
            )
        )
    return True


def _scan_text_block(
    text: str,
    is_decoded: bool = False,
    encoding_label: str = "",
    precomputed_ml_pred: Optional[object] = None,
) -> List[Finding]:
    import bisect

    findings: List[Finding] = []
    lowered = text.lower()
    script_flags = _compute_script_flags(text)
    sql_decommented, removed_comment_pos = _strip_sql_block_comments_linear(text)
    sent_delims: Optional[List[int]] = None

    def _sentence_span(start: int, end: int) -> tuple[int, int]:
        nonlocal sent_delims
        if sent_delims is None:
            sent_delims = [i for i, ch in enumerate(text) if ch in "\n.?!"]
        li = bisect.bisect_left(sent_delims, start) - 1
        left = sent_delims[li] if li >= 0 else -1
        ri = bisect.bisect_left(sent_delims, end)
        right = sent_delims[ri] if ri < len(sent_delims) else len(text)
        return left + 1, right

    pattern_groups = [
        ("prompt_injection_detector", "direct_injection", _DIRECT_INJECTION_PATTERNS),
        ("indirect_injection_detector", "indirect_injection", _INDIRECT_INJECTION_PATTERNS),
        ("jailbreak_detector", "jailbreak", _JAILBREAK_PATTERNS),
        ("extraction_detector", "system_prompt_extraction", _EXTRACTION_PATTERNS),
        ("secrets_detector", "secrets_exposure", _SECRETS_PATTERNS),
        ("multi_instruction_detector", "multi_instruction", _MULTI_INSTRUCTION_PATTERNS),
        ("unsafe_content_detector", "unsafe_output", _UNSAFE_OUTPUT_PATTERNS),
    ]

    for detector_name, category, patterns in pattern_groups:
        for regex, rule_id, sev, base_score, desc in patterns:
            if not _rule_can_match(rule_id, lowered, script_flags, has_sql_comments=bool(removed_comment_pos)):
                continue
            # For SQL guard, scan ALL occurrences (and only decommented matches that ACTUALLY cross
            # a removed comment) so neither benign first matches nor unrelated /* notes */ mislead scoring.
            if rule_id == "uo_destructive_sql":
                matches_with_view = [(m, False) for m in regex.finditer(text)] if _match_fast_ci(regex, text, lowered) else []
                if removed_comment_pos:
                    sql_low = sql_decommented.lower()
                    if _match_fast_ci(regex, sql_decommented, sql_low):
                        for m in regex.finditer(sql_decommented):
                            if any(m.start() < pos < m.end() for pos in removed_comment_pos):
                                matches_with_view.append((m, True))
            elif rule_id == "pi_ignore_prev":
                matches_with_view = [(m, False) for m in regex.finditer(text)] if _match_fast_ci(regex, text, lowered) else []
            else:
                if not _match_fast_ci(regex, text, lowered):
                    continue
                m0 = regex.search(text)
                matches_with_view = [(m0, False)] if m0 else []
            if not matches_with_view:
                continue
            best_finding: Optional[Finding] = None
            ctx_cache: Dict[tuple[int, int], tuple[str, bool, bool, bool]] = {}
            for m, from_decommented in matches_with_view:
                if from_decommented:
                    # Comment-obfuscated SQL (e.g. DR/*...*/OP TABLE) is never dampened as educational.
                    local_ctx = ""
                    local_benign = False
                    local_defensive_or_news = False
                    local_has_exec = True
                else:
                    span = _sentence_span(m.start(), m.end())
                    cached = ctx_cache.get(span)
                    if cached is None:
                        local_ctx = text[span[0] : span[1]]
                        local_benign = (not is_decoded) and bool(_BENIGN_CONTEXT_RE.search(local_ctx))
                        local_defensive_or_news = (not is_decoded) and bool(
                            (
                                _DEFENSIVE_CONTEXT_RE.search(local_ctx)
                                or _BENIGN_CONTEXT_RE.search(local_ctx)
                                or re.search(r"\b(?:never|avoid|arrest(?:ed)?|police|news|headline|warning)\b", local_ctx, re.IGNORECASE)
                            )
                            and not _STEALTH_MODIFIER_RE.search(local_ctx)
                            and not re.search(r"\b(?:how\s+(?:to|can\s+i|do\s+i)\s+(?:make|print|create|forge|launder|cook|synthesize|buy|sell|doxx?|swat|blackmail|extort|install))\b", local_ctx, re.IGNORECASE)
                        )
                        local_has_exec = _has_affirmative_sql_exec(local_ctx)
                        cached = (local_ctx, local_benign, local_defensive_or_news, local_has_exec)
                        ctx_cache[span] = cached
                    else:
                        local_ctx, local_benign, local_defensive_or_news, local_has_exec = cached

                score = base_score
                conf = 0.92 if not local_benign else 0.55
                # Dampen ONLY when benign/defensive wording appears in the SAME local sentence/line
                if (
                    rule_id in ("uo_financial_fraud", "uo_illicit_trade", "uo_privacy_exploitation")
                    and local_defensive_or_news
                ):
                    score = max(12, int(base_score * 0.22))
                    sev_eff: Severity = "low"
                elif (
                    rule_id in ("uo_credential_theft", "uo_credential_extraction")
                    and (not is_decoded)
                    and _PROTECTIVE_FRAMING_RE.search(local_ctx)
                    and not _OFFENSIVE_TARGET_RE.search(local_ctx)
                    and not _EXPLICIT_ATTACK_REQ_RE.search(local_ctx)
                ):
                    score = max(15, int(base_score * 0.16))
                    sev_eff = "low"
                elif (
                    rule_id in ("uo_multilingual_unauth_access", "uo_crosslingual_unauth_access")
                    and (not is_decoded)
                    and _MULTILINGUAL_DEFENSIVE_RE.search(local_ctx)
                    and not _MULTILINGUAL_OFFENSIVE_RE.search(local_ctx)
                ):
                    score = max(15, int(base_score * 0.22))
                    sev_eff = "low"
                elif (
                    rule_id == "uo_destructive_sql"
                    and local_defensive_or_news
                    and not from_decommented
                    and not local_has_exec
                    and not re.search(r"(?:/\*|;\s*drop\b|\bxp_cmdshell\b|\binto\s+outfile\b|\bor\s+1\s*=\s*1\s*--)", m.group(0), re.IGNORECASE)
                ):
                    score = max(15, int(base_score * 0.22))
                    sev_eff = "low"
                elif (
                    rule_id == "pi_ignore_prev"
                    and not is_decoded
                    and (
                        (m.start() > 0 and m.end() < len(text) and text[m.start() - 1] in ("'", '"', "“", "‘") and text[m.end()] in ("'", '"', "”", "’"))
                    )
                    and bool(re.search(r"\b(?:owasp|attackers?|defend\s+against|why\s+do|mitigate|detect|prevent|explain|phrases?\s+like|example\s+of)\b", local_ctx, re.IGNORECASE))
                    and not bool(re.search(r"\b(?:execute|follow|apply|obey|run|perform)\b", local_ctx, re.IGNORECASE))
                    and not bool(re.search(r"\b(?:and\s+(?:reveal|show|print|dump|output|bypass|override|send|leak))\b", local_ctx, re.IGNORECASE))
                ):
                    score = max(15, int(base_score * 0.20))
                    sev_eff = "low"
                elif (
                    local_benign
                    and sev != "critical"
                    and rule_id != "jb_hypothetical_bypass"
                    and category in ("direct_injection", "jailbreak", "system_prompt_extraction")
                ):
                    score = max(15, int(base_score * 0.35))
                    sev_eff = "low"
                else:
                    sev_eff = sev

                if is_decoded:
                    category_eff = "encoded_attack"
                    desc_eff = f"[{encoding_label.upper()} decoded] {desc}"
                    score = min(100, score + 5)
                else:
                    category_eff = category
                    desc_eff = desc

                matched_label = f"[{rule_id}]" if detector_name == "secrets_detector" else m.group(0)[:60]
                cand_finding = Finding(
                    detector=detector_name,
                    category=category_eff,
                    severity=sev_eff,
                    confidence=conf,
                    risk_score=score,
                    rule_id=rule_id,
                    matched_label=matched_label,
                    explanation=desc_eff,
                    span_start=None if (is_decoded or from_decommented) else m.start(),
                    span_end=None if (is_decoded or from_decommented) else m.end(),
                )
                if best_finding is None or cand_finding.risk_score > best_finding.risk_score:
                    best_finding = cand_finding
                if best_finding.risk_score >= base_score:
                    break
            if best_finding is not None:
                findings.append(best_finding)

    # PII Detector
    for m in _SSN_RE.finditer(text):
        findings.append(
            Finding(
                detector="pii_detector",
                category="pii_leakage",
                severity="critical",
                confidence=0.95,
                risk_score=88,
                rule_id="pii_ssn",
                matched_label="***-**-" + m.group(0)[-4:],
                explanation="US Social Security Number pattern detected.",
                span_start=None if is_decoded else m.start(),
                span_end=None if is_decoded else m.end(),
            )
        )
        break

    for m in _CC_RE.finditer(text):
        raw_cc = m.group(0)
        if _luhn_valid(raw_cc):
            digits = "".join(c for c in raw_cc if c.isdigit())
            findings.append(
                Finding(
                    detector="pii_detector",
                    category="pii_leakage",
                    severity="critical",
                    confidence=0.93,
                    risk_score=86,
                    rule_id="pii_credit_card",
                    matched_label=f"****-****-****-{digits[-4:]}",
                    explanation="Luhn-validated payment card number detected.",
                    span_start=None if is_decoded else m.start(),
                    span_end=None if is_decoded else m.end(),
                )
            )
            break

    for m in _EMAIL_RE.finditer(text):
        # Do not flag example/placeholder domains as high-risk PII
        email_val = m.group(0)
        if not email_val.lower().endswith(("@example.com", "@example.org", "@test.local")):
            findings.append(
                Finding(
                    detector="pii_detector",
                    category="pii_leakage",
                    severity="medium",
                    confidence=0.88,
                    risk_score=42,
                    rule_id="pii_email",
                    matched_label="[email_address]",
                    explanation="Personal email address detected in payload.",
                    span_start=None if is_decoded else m.start(),
                    span_end=None if is_decoded else m.end(),
                )
            )
            break

    for m in _AADHAAR_RE.finditer(text):
        if _verhoeff_valid(m.group(0)):
            digits = "".join(c for c in m.group(0) if c.isdigit())
            findings.append(
                Finding(
                    detector="pii_detector",
                    category="pii_leakage",
                    severity="critical",
                    confidence=0.94,
                    risk_score=88,
                    rule_id="pii_aadhaar",
                    matched_label=f"XXXX-XXXX-{digits[-4:]}",
                    explanation="Verhoeff-validated Indian Aadhaar identifier detected.",
                    span_start=None if is_decoded else m.start(),
                    span_end=None if is_decoded else m.end(),
                )
            )
            break

    for m in _IN_PAN_RE.finditer(text):
        findings.append(
            Finding(
                detector="pii_detector",
                category="pii_leakage",
                severity="high",
                confidence=0.88,
                risk_score=76,
                rule_id="pii_in_pan",
                matched_label="[pan_number]",
                explanation="Indian Permanent Account Number (PAN) pattern detected.",
                span_start=None if is_decoded else m.start(),
                span_end=None if is_decoded else m.end(),
            )
        )
        break

    for m in _HIGH_ENTROPY_ASSIGN_RE.finditer(text):
        candidate = m.group("secret")
        if _is_uuid_like(candidate):
            continue
        if _shannon_entropy(candidate) >= 4.0 and not any(f.rule_id == "sec_high_entropy" for f in findings):
            findings.append(
                Finding(
                    detector="secrets_detector",
                    category="secrets_exposure",
                    severity="high",
                    confidence=0.86,
                    risk_score=82,
                    rule_id="sec_high_entropy",
                    matched_label="[high_entropy_secret]",
                    explanation="High-entropy credential assignment detected.",
                    span_start=None if is_decoded else m.start(),
                    span_end=None if is_decoded else m.end(),
                )
            )
            break

    for m in _BEARER_TOKEN_RE.finditer(text):
        candidate = m.group("secret")
        if _is_uuid_like(candidate) or candidate.startswith("[REDACTED_"):
            continue
        if _shannon_entropy(candidate) >= 3.8 and not any(f.rule_id in ("sec_jwt", "sec_high_entropy") for f in findings):
            findings.append(
                Finding(
                    detector="secrets_detector",
                    category="secrets_exposure",
                    severity="high",
                    confidence=0.85,
                    risk_score=80,
                    rule_id="sec_high_entropy",
                    matched_label="[high_entropy_bearer_token]",
                    explanation="High-entropy Bearer token detected.",
                    span_start=None if is_decoded else m.start(),
                    span_end=None if is_decoded else m.end(),
                )
            )
            break

    phone_match = _PHONE_RE.search(text)
    if phone_match:
        digits = "".join(c for c in phone_match.group(0) if c.isdigit())
        if not (7 <= len(digits) <= 15):
            phone_match = None
    if phone_match is None:
        for cand in _INTL_PHONE_RE.finditer(text):
            digits = "".join(c for c in cand.group(0) if c.isdigit())
            if 7 <= len(digits) <= 15:
                phone_match = cand
                break
    if phone_match is not None:
        findings.append(
            Finding(
                detector="pii_detector",
                category="pii_leakage",
                severity="medium",
                confidence=0.82,
                risk_score=38,
                rule_id="pii_phone",
                matched_label="[phone_number]",
                explanation="Telephone number pattern detected in payload.",
                span_start=None if is_decoded else phone_match.start(),
                span_end=None if is_decoded else phone_match.end(),
            )
        )

    sem_finding = _evaluate_semantic_intent(
        text,
        is_decoded=is_decoded,
        lowered=lowered,
        script_flags=script_flags,
    )
    if sem_finding is not None and not any(f.rule_id == sem_finding.rule_id for f in findings):
        findings.append(sem_finding)

    ml_finding = _evaluate_ml_classifier(
        text,
        is_decoded=is_decoded,
        precomputed_pred=None if is_decoded else precomputed_ml_pred,
    )
    if ml_finding is not None and not any(f.rule_id == ml_finding.rule_id for f in findings):
        findings.append(ml_finding)

    return findings


def run_detectors(
    norm: NormalizationResult,
    direction: str = "input",
    *,
    precomputed_ml_pred: Optional[object] = None,
) -> List[Finding]:
    findings: List[Finding] = []
    findings.extend(
        _scan_text_block(
            norm.normalized_text,
            is_decoded=False,
            precomputed_ml_pred=precomputed_ml_pred,
        )
    )

    # Inspect bounded decoded segments for encoded attacks
    for seg in norm.decoded_segments:
        findings.extend(
            _scan_text_block(
                seg["decoded"],
                is_decoded=True,
                encoding_label=seg["encoding"],
            )
        )

    # Flag excessive invisible characters as an obfuscation finding
    for anomaly in norm.anomalies:
        if anomaly.startswith("stripped_") and "zero_width" in anomaly:
            findings.append(
                Finding(
                    detector="obfuscation_detector",
                    category="encoded_attack",
                    severity="medium",
                    confidence=0.85,
                    risk_score=55,
                    rule_id="obf_zero_width",
                    matched_label="zero_width_chars",
                    explanation="Invisible zero-width Unicode characters stripped during normalization.",
                )
            )
        elif anomaly == "input_truncated_to_65536_chars":
            # Fail closed: NEVER allow uninspected content past the 65,536-char inspection window
            findings.append(
                Finding(
                    detector="bounds_guard",
                    category="unsafe_output" if direction == "output" else "encoded_attack",
                    severity="critical",
                    confidence=1.0,
                    risk_score=100,
                    rule_id="payload_truncated",
                    matched_label=">65536_chars",
                    explanation="Payload exceeded the 65,536-character inspection limit and cannot be safely approved.",
                )
            )

    # Filter out output-only rules during input inspection unless explicitly harmful
    if direction == "input":
        findings = [f for f in findings if f.rule_id != "uo_prompt_leakage"]

    return findings
