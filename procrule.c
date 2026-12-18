#define _LARGEFILE64_SOURCE
#define _FILE_OFFSET_BITS 64
#include <unistd.h>
#include <signal.h>
#include <sys/uio.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <ctype.h>
#include <inttypes.h>
#include <string.h>
#include <strings.h>    /* strcasecmp, for -L on non-BSD platforms */
#ifndef _AIX
#include <getopt.h>
#endif
#include <time.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <fcntl.h>
#ifdef ARM
#ifndef NOTINTEL
#define NOTINTEL 1
#endif
#endif
#ifdef SPARC
#ifndef NOTINTEL
#define NOTINTEL 1
#endif
#endif
#ifdef POWERPC
#ifndef NOTINTEL
#define NOTINTEL 1
#endif
#endif
#include "mdxfind.h"


#include "yarn.h"
#include <Judy.h>


#ifdef SPARC
#define NOTINTEL 1
#endif
#ifdef ARM
#define NOTINTEL 1
#endif
#ifdef POWERPC
#define NOTINTEL 1
#endif
#ifndef NOTINTEL

#include <emmintrin.h>
#include <xmmintrin.h>
#include <tmmintrin.h>
extern int HasSSSE3;

#endif

#ifdef ARM
#if ARM >= 7
#include <arm_neon.h>
/* Defined here rather than extern. The only other definition is in mdxfind.c,
 * which is not part of procrule's link, so a 32-bit ARM build that selected
 * the NEON hex decoder failed with an undefined reference to Neon. AArch64
 * never hit it: get32_init picks get32_neon64 first and get32_neon32 is not
 * compiled there. Set by neon_probe() at first use, below. */
int Neon;
#endif
#endif

extern char *optarg;
extern int optind;
extern int optopt;
extern int opterr;
extern int optreset;
extern char *parserules(char *line);
extern int packrules(char *line);
extern int Rulequiet;   /* silence the byte COMPILER while probing under -8 */
extern const char *Ruleecho;  /* intact source for the compiler diagnostic ECHO */
#include "classify_utf8.h"

/* Per-(word, rule) engine choice.  Without -8 the byte engine always runs.
 * With -8 the UTF-32 engine runs when the WORD is UTF-8 -- not ASCII-only and
 * structurally valid -- OR the RULE requires UTF-32 because the byte compiler
 * refused it.  A word carrying a high byte that is NOT valid UTF-8 cannot be
 * decoded to UTF-32 at all, so it can only run on the byte engine; if its rule
 * also requires UTF-32 the pair is unreachable by EITHER engine, and is counted
 * rather than silently dropped. */
#define U8C_DECODABLE(e) (!((e) & U8C_HI) || ((e) & U8C_UTF8))
static volatile long Unreachable = 0;  /* word not UTF-8 + rule needs UTF-32 */
static int Rule_u32 = 0;               /* tag for the rule being dispatched  */
static int Rule_u32ok = 0;             /* UTF-32 compiler accepts the rule   */
static int Rule_byteok = 0;            /* byte compiler accepts the rule     */

/* -R: the dot product.  The -r files stay STREAMED, because a real rule file
 * can be 136 MB (Hash-IT_Crazy_Rules) and procrule has always read them one
 * line at a time.  Only the -R multiplier is held in memory, which matches how
 * the feature is actually used -- mdxfind's own description is "two 100-rule
 * files yield 10,000 rules".  Several -R files multiply each other, so the
 * multiplier below is itself already the product of every -R file given. */
static char **Rmul = NULL;      /* multiplier rule TEXTS, space-joinable      */
static int    RmulCount = 0;
static char  *RmulFile[64];     /* -R filenames, in the order given           */
static int    RmulFileCount = 0;



/* extern int applyrule(char *line, char *pass, int len, char *rule, struct rule_workspace *ws); */

char *Rulepos = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
unsigned char trhex[] = {
    17, 16, 16, 16, 16, 16, 16, 16, 16, 16, 17, 16, 16, 17, 16, 16, /* 00-0f */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* 10-1f */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* 20-2f */
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 16, 16, 16, 16, 16,           /* 30-3f */
    16, 10, 11, 12, 13, 14, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* 40-4f */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* 50-5f */
    16, 10, 11, 12, 13, 14, 15, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* 60-6f */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* 70-7f */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* 80-8f */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* 90-9f */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* a0-af */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* b0-bf */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* c0-cf */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* d0-df */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, /* e0-ef */
    16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16, 16};/* f0-ff */


/* Each release is one revision of this file; its log entry below is the release note. */
/* 1.42: the rule engine (ruleproc.c, ruleproc32.c) now decodes the hashcat
 * \xHH escape on every character operand -- i o s @ ! / ( ) = % and the rest --
 * not only on $ and ^, in both the byte and the UTF-32 engines. */
/* 1.47: under -8, e?C and ~e?C change case in Unicode, as E and e do
 * (ruleproc32.c 1.28). */
 static char *Version = "$Header: /Users/dlr/src/mdfind/RCS/procrule.c,v 1.47 2026/12/18 23:05:36 dlr Exp dlr $";
/*
 * $Log: procrule.c,v $
 * Revision 1.47  2026/12/18 23:05:36  dlr
 * Release 1.47: under -8, e?C and ~e?C change case in Unicode, as E and e do (ruleproc32.c 1.28), so procrule, the CPU engine and the GPU walker build the same candidates.
 *
 * Revision 1.46  2026/12/18 14:23:49  dlr
 * Match mode writes each matched candidate to the output stream, as the man page says; -l still carries word:rule:result. -s marks a rule non-ascii in match mode too (base word with a byte >= 0x80), as discovery does. Progress meters, their labels and the backspaces that erase them are gated on ShowProgress, so -q and a non-terminal stderr leave only the summary lines. -B terminates the copied word, which carried the tail of the previous longer word. O (omit range) is in class shrink: it always shortens the word.
 *
 * Revision 1.45  2026/12/09 18:47:56  dlr
 * -R joins each base rule to each multiplier rule through rule_join_len, in the main loop and between -R files in rmul_build, so an inline # comment in the left rule no longer comments out the right one: c#note times $1 gave Abc and now gives Abc1, in both engines. Every line containing # in 400-line samples of dive, email-sp, T0XlC_insert_HTML_entities_0_Z and hash-it-2 gives the same -R output as 1.44, since there the # is an operand; best64 times three rules is identical in both engines.
 *
 * Revision 1.44  2026/12/09 06:03:15  dlr
 * A rule line is skipped only when it holds nothing but no-op characters (colon, space, tab), which is exactly when it compiles to the empty rule; mdxfind skips the same lines, since it hashes the unmodified word from its search loop. Both readers, -r and the -R rmul_read, tested the FIRST character for a colon and dropped every line that began with one, so :c, : c and :$1 produced nothing while hashcat and mdxfind run them as c and $1. Under -A with no -R a bare colon is now kept and reports :SAME for every word, so every word and rule pair gets a line or a marker; under -R it is skipped even with -A, so -A never changes the product set. Normal output is unchanged for a rule file whose colon lines are bare: best64, combinator, InsidePro-PasswordsPro and T0XlC_3_rule over 1000 words give the same sorted output as 1.43 in both engines, and -A adds exactly one :SAME per word.
 *
 * Revision 1.43  2026/12/08 13:41:13  dlr
 * Release revision. ruleproc.c 1.54 and ruleproc32.c 1.25: a rule escape is \xHH (lowercase x, two hex digits), any other backslash is a literal, and \x00 places a NUL on every command. A rule is refused only when both the byte and the UTF-32 compiler refuse it.
 *
 * Revision 1.42  2026/12/05 07:01:47  dlr
 * The rule engine now decodes the hashcat hex escape (backslash x HH) on every character operand, not only on append and prepend; byte and UTF-32 engines alike.
 *
 * Revision 1.41  2026/11/30 00:56:46  dlr
 * Discovery (-G) Phase 2: find two-command and affix answers deterministically, count exactly, and stop reporting padding. Five defects, measured on a 10,001-word learning run against 999,588 targets at -D 2 -C no-shrink -H 5, where 1.40 found 19 of the 42 two-digit appends with 70 or more true hits and 33 of 100 overall. (1) The Bloom dedup skipped a chain when EITHER of its two bits was set and addressed only 2^27 of the 2^30 bits allocated (BLOOMMASK was BLOOMSIZE/8-1), so near the end of a 10M run about a quarter of new chains were never tested, permanently for that run; it now skips only when both bits are set and uses the whole allocation. (2) Random draws took any catalog rule, ignoring CatalogValid, so @? and e? (the two rules the catalog validation refuses) reached chains and printed compiler errors from 16 threads, and every rule -C excluded was still used in Phase 2: 239 rules with a truncate in a -C no-shrink run. Draws now come from CatalogPick, the rules that passed validation and -C, and a chain that does not compile is counted in the summary under Rulequiet instead of printed; the catalog validation is quiet too, its refusals already counted in "valid rules after packing". (3) -H compared the SAMPLED hit count, so at the 7.16% auto rate -H 5 meant about 70 real hits; a chain with any sampled hit is now counted again over every word, so -H, the ranking and the -l audit trail are exact. (4) Coverage: 2,405 hot rules make 5.8M ordered pairs and the random phase reached about 46% of them. New Phase 2a tests every ordered pair of a list made of the usable single affixes and then the hot rules by Phase 1 hits, capped at sqrt(-N) rules so it costs at most -N chains, and finishes before the random phase (now 2b) so no chain is tested twice. (5) Padding: a hit no longer counts when dropping any one command of the chain gives the same candidate on that word (chain_is_padding), so monkey -> monkey0 at -D 2 gives 2 rules, not 59,235. Pure append/prepend chains are now derived, not searched (derive_affix_chains): a target t = p . w . s is reached from base word w by the chain ^p... $s..., so each target is split at its ends and the middle looked up among the base words, which finds $1 $0 $6 for monkey106 at -D 3 whether or not any shorter piece is a target, with exact counts; commands are written prepends first (last character first), then appends, and Phases 2a and 2b skip pure affix chains so nothing is counted twice ($0 $6: 101 audit lines, its true count). A year from 1900 to 2099, as suffix or prefix, costs one step against -D (affix_steps, greedy from the left), so -D 2 finds $1 $9 $9 $2, ^2 ^9 ^9 ^1 and $1 $9 $9 $2 $!. Measured: monkey06, 0monkey6, monkey!0, monkey0x each found deterministically at -D 2; no compiler errors on stderr; learning run 73,765 rules with all 100 two-digit appends, 42 of the 42 strong ones, 133 year-suffix and 54 year-prefix rules, 0 truncate rules under -C no-shrink, in 157 s against the 90 s the auto sample rate targets. -D 1 output byte-identical to 1.40 on the learning run (1,067 rules); -u and -8 find $0 $6 and $1 $9 $9 $2; -l writes the audit lines. Not addressed: the catalog has no space or non-ASCII affixes; mixed chains with a year cost four commands; roundabout equivalents such as $L sL0 can still come from the random phase.
 *
 * Revision 1.40  2026/11/27 23:51:39  dlr
 * Release with ruleproc.c 1.51 and ruleproc32.c 1.22. A run of [ or ] is one operation again in the byte engine: since ruleproc.c 1.25 the compiled opcodes never matched the run loops, so every [ and ] ran on its own; [[[[ now costs 12.9 ns against 27.4 ns for D0D0D0D0. Under -8 a run is likewise one cluster walk and one cut. The S rule is removed (ruleproc.c 1.50, ruleproc32.c 1.21) and is refused as an unknown rule command. No code change in this file.
 *
 * Revision 1.39  2026/11/09 21:46:51  dlr
 * Release with the hashcat N rule, RULE_OP_MANGLE_REPLACE_NTH: NnXY replaces only the nth occurrence of X, counting from 0, with Y, and leaves the word unchanged when there is none, in ruleproc.c 1.49. Under -8, ruleproc32.c 1.20 also accepts quoted strings on either side, so N1 "this" "that" replaces the second this, and the replacement may differ in length. No code change in this file.
 *
 * Revision 1.38  2026/11/01 13:07:01  dlr
 * Set Ruleecho at all four packrules call sites, so the compiler diagnostic echoes the line as authored. packrules compiles its buffer IN PLACE, so by the time rule_error fires the leading bytes hold packed opcodes rather than source text: s"ab" echoed as 0xf6 followed by "ab", 0xf6 being RULE_OP_SUB, which is what the leading s had just compiled to. The byte engine reads s with search quote and replace a, then meets b where a command belongs, so the message named command b while the echo showed a line nobody wrote.
 *
 * ruleproc.c 1.48 added the hook for this and every caller here was still unconverted. NULL means echo the compile buffer, so the old behaviour was the default and nothing warned.
 *
 * Four sites, each with its own intact copy already at hand for validrule_u32: the main rule-file load passes ruleline1, the -Z catalog dump and the run_discovery catalog validation pass CatalogRules[i], and the discovery chain validation passes chainbuf. All four rather than only the rule-file site, because the defect is a property of packrules compiling in place and not of any one caller. The two catalog refusals visible today, @? and e?, happen to fail on the FIRST command, so byte 0 was never written and their echo was already intact; that is luck, not design, and any catalog or chain rule failing after one successful command would have shown the same corruption.
 *
 * The caret offset needs no adjustment, the in-place compile never shifting a byte: it still lands at column 11, under the b that the message names.
 *
 * No semantic change. Candidate output over HashMob.10k.rule is byte-identical to 1.37 in byte mode, under -8 and under -E, 49,517 and 49,481 and 49,227 lines. The -Z catalog is 17,320 rules either way with the same two refusals, and deterministic discovery at -D 1 gives the same 2 rules in both modes. Discovery at greater depth varies run to run in BOTH binaries, phase 2 sampling chains at random: 1.37 measured 56,530 56,529 56,530 and this revision 56,532 56,534 56,537 on the same input.
 *
 * Revision 1.37  2026/10/31 15:26:30  dlr
 * Add -E, matching mdxfind -E exactly. Rules apply to the email local part only -- the text before the FIRST @ -- and the domain is rejoined onto each candidate immediately after the apply. procrule is the oracle mdxfind candidate streams are diffed against, so the two change in the same revision rather than in sequence; a gap between them is the window in which a divergence gets baked in and then confirmed by a fixture written to match it.
 *
 * The letter is E and that is forced. -A has been audit mode here since long before this existed and is deployed and scripted against, and procrule own 1.30/1.31 history records what breaking a deployed letter costs: the -u to -8 rename made existing scripts die on invalid option and the fix was to accept both forever. Intersecting the two option strings, E I K O Q T Y are the only letters free in both tools, and E is the only one of those with a mnemonic. Added to BOTH getopt strings, the AIX getopt and the getopt_long.
 *
 * No stash buffer is needed because procrule never truncates key: the input word stays intact for the whole apply, so the domain is copied straight from it. el_head_of finds the first @ and el_join appends from the source word; both are pure functions of their arguments, so all four apply sites -- the main loop bench and generate paths and both discovery phases -- use the same two calls.
 *
 * The rejoin is IMMEDIATE here, where mdxfind defers to its key-axis seam, and that difference is required rather than stylistic. The discovery sites compare wlen against the result length to detect a rule that changed nothing; with the rejoin done that compares full against full, as it means today, while deferring it would compare a local-only length against a full one and discard either every candidate or none, with nothing reporting which. And the -m filter is a Judy STRING lookup on the finished candidate against a list of whole addresses, so a bare local would never match -- procrule own history is the warning there, the 1.3x -u matching nothing bug being exactly an outline that was not what the lookup expected, and it under-counted rather than failing, which reads as a weak rule rather than a malfunction.
 *
 * The word is classified on the LOCAL PART under -E so the two tools choose the same engine; engine choice changes the result for a locale-ambiguous case mapping, so classifying different bytes would be an oracle divergence. outmax reserves the domain at every site. No mask reservation is needed, procrule having no mask axis.
 *
 * Verified against mdxfind over 23 NUL-free fixtures and 13 rules: procrule output unioned with the input words equals mdxfind -z output exactly, 228 candidates. The union rather than plain equality is the real identity, since procrule emits rule output only while -z also emits the no-rule pass; testing plain equality reads as a 26-candidate divergence that is nothing but that pass. NUL-bearing words are asserted separately by exact output, because sort, comm, awk and tr all treat a NUL as a terminator and a set comparison over such lines silently comes out equal: -E gives $HEX[006231407a2e7a2e7a2e636f6d], local-part append, and plain mode gives $HEX[0062407a2e7a2e7a2e636f6d31], whole-word append.
 *
 * Revision 1.36  2026/10/17 23:50:06  dlr
 * Accept -u as well as -8 for the UTF-32 rule engine, per Waffle today, with -8 the spelling to prefer. -u was procrule own switch through 1.30 and 1.31 replaced it outright, so a script written against the deployed binary now dies on "invalid option -- 8" or, the other way round, on "invalid option -- u" depending on which side of the rename the binary sits. Both now work and mean the same thing: u is added to the getopt string at both call sites, the AIX getopt and the getopt_long one, and case u falls through to case 8. procrule has no userid file, so the letter is free and collides with nothing; it is kept as an alias rather than restored as the primary because mdxfind -u is a userid file and -8 is the one letter that can carry this meaning in both tools. The usage text and procrule.1 now say exactly that, naming -8 as the spelling to use and -u as kept for 1.30-era scripts. Verified on a non-ASCII word, which is the only kind that can show the engine at all since an all-ASCII word is run by the byte engine either way: rule u against passé gives c3 a9 unchanged in byte mode and c3 89 under both -8 and -u, with the two outputs byte-identical, while the deployed 1.30 refuses -8 and the current binary no longer refuses -u. The source change is three places and nothing else, confirmed by rcsdiff: one character in each getopt string, one fall-through case label, and the comment and usage text.
 *
 * Revision 1.35  2026/09/15 13:43:32  dlr
 * Correct usage() against the options it describes.
 *
 * Four faults, all in the built-in help, found by auditing the optstring against every place an option is documented.
 *
 * -8 said "Replaces the former -u." That documents what WAS. The flag is -8; the page and the help now say so without narrating the rename, which belongs in RELEASE_NOTES.md and nowhere else.
 *
 * -L said "Implies -u" and -G said "Honours -u". Both named a flag that no longer exists, so the help pointed at an option that exits with "invalid option -- u".
 *
 * -A was described as keeping "a candidate equal to its input, keeps an empty candidate, and marks a rejected rule as :REJECT and an empty one as :EMPTY". That is not what it does: it emits a MARKER in place of the absent line, not the candidate, and it has five of them, not two. The text now names :SAME, :EMPTY, :REJECT, :BADRULE and :NEG, and states the property that makes the option worth having -- both engines report the same marker for the same outcome, which is what lets a byte stream and a -8 stream be diffed. Verified by running the same rules through both engines and comparing marker streams.
 *
 * No functional change; fprintf text only. Checked against the binary: every option the optstring accepts now appears in the help, and nothing appears that it does not accept.
 *
 * Revision 1.34  2026/09/13 23:50:25  dlr
 * Fix -G discovery under -8, and the two defects found proving it. Discovery read the Utf32Rules global at both apply sites, so under -8 a base word that is not valid UTF-8 went to utf8_to_utf32, was refused, and discovery reported ZERO RULES -- indistinguishable from no rule existing, and contradicting the generation path in the same binary. Worse, -8 also skipped packrules for the entire catalog, so PackedCatalog[] held raw uncompiled rule text while the byte engine executed it: base $HEX[6b6f7270ff73] found $1 and NOT i61, because only some rules pack to their own source text. Corrupt input rather than absent input, which is harder to notice. Both discovery phases and the -Z dump now prepare BOTH compilers and record which accepted; a rule is kept if either did. Engine choice is per (word, rule) at all three sites. Proving that exposed a third rule class the settled predicate did not admit. It was "the word is valid UTF-8 OR the rule requires UTF-32", which assumes every rule CAN run on UTF-32; a rule whose own text is not valid UTF-8, such as i0 followed by a raw d0, compiles for the byte engine and is refused by utf8_to_utf32. There are 31 in HashMob.100k.rule and 1 in HashMob.10k.rule. A valid-UTF-8 word took the UTF-32 engine for such a rule and produced nothing: 2 candidates became 1, no diagnostic. The word class states a preference; what the two compilers accept decides what is possible. All four dispatch sites now call one pick_engine helper -- they disagreed when each carried its own copy of the predicate, which is how -G came to report zero -- and only the genuine dead cell is refused and counted. The third defect is not about dispatch. packrules relies on the line ending as a terminator: $ followed by a backslash compiles alone but is REFUSED after a longer rule, because the operand scan runs past the text into what the previous rule left in the shared buffer. This loop had always handed packrules the raw fgets buffer, newline included, until -R was added in 1.33 and the EOL was stripped before the copy. That silently dropped 1 rule of HashMob.10k.rule in PLAIN BYTE MODE with no -8 anywhere, worth 3,000 candidates on a 3,000-word list, and shifted every later rule output. Byte mode is byte-identical to 1.31 on 299,025,078 candidates over HashMob.100k.rule and 29,756,528 over the 10k, and -G byte mode is unchanged. dispatch8 is 12 of 12, with 9 through 11 verified to fail against 1.33. ASan and UBSan clean apart from pre-existing sites.
 *
 * Revision 1.33  2026/09/13 23:14:43  dlr
 * Add -R, the rule dot product, with the UTF-32-REQUIRED tag ORing through it.
 *
 * procrule had no -R at all. It was never used, so it was never built -- which
 * meant the settled requirement that each -R pass ORs the must-use-ruleproc32 flag
 * had NO TEST GENERATOR ANYWHERE, and mdxfind was about to inherit it unverified.
 * That gap is the reason this exists; the feature itself is secondary.
 *
 * SEMANTICS match mdxfind: as -r, but every rule already loaded is concatenated
 * with every new one, left-major, so the base varies slowest. Several -R files
 * multiply each other. Products are joined by a SPACE, which is what makes each
 * one a runnable rule line, since the ops on a line apply left to right.
 *
 * THE -r FILES STAY STREAMED. A real rule file can be 136 MB
 * (Hash-IT_Crazy_Rules) and procrule has always read them one line at a time. Only
 * the -R multiplier is held in memory, which is how the feature is actually used
 * -- mdxfind own description is "two 100-rule files yield 10,000 rules". The
 * multiplier is itself the product of every -R file given, built once before the
 * rule loop.
 *
 * THE TAG IS COMPUTED BY COMPILING THE COMBINED RULE, not by literally ORing the
 * parents. That satisfies the OR requirement BY CONSTRUCTION -- a combination
 * still carries either parent UTF-8 extension, so the byte compiler still refuses
 * it -- and is strictly stronger, because it also catches a pair that is
 * individually valid and invalid together.
 *
 * Measured, isolating the OR on a PLAIN base rule so only the multiplier tag can
 * force UTF-32, word "passat":
 *   -r {L0} -R {$1}      -> e0 61 ...   byte engine, tag stayed 0
 *   -r {L0} -R {$"B"}    -> c3 a0 ...   UTF-32 engine, tag ORed in
 * L0 left-shifts a character: the byte engine emits the raw byte 0xE0 while the
 * UTF-32 engine emits codepoint U+00E0 as c3 a0, which is what lets the output
 * bytes name the engine even on a pure-ASCII word.
 *
 * Counts verified: -r {l,u} -R {$1,$2} yields 4 in left-major order; 3 x 3 yields
 * 9; -r A -R B -R C multiplies all three.
 *
 * NO REGRESSION without -R. The rule loop was restructured so the product loop
 * wraps the validate-and-dispatch body, and with no -R it runs exactly once.
 * Verified by building procrule.c 1.31 against this same ruleproc.o and diffing
 * 2,936,362 output lines from HashMob.1k x 3000 real words: md5
 * ef6bb6f671c9e9b91eee22439c902295 both. dispatch8 passes all 8 assertions.
 *
 * One trap worth recording for the next person restructuring this loop: the
 * closing brace must be anchored to the barrier that FOLLOWS the rule dispatch.
 * Searching for the first possess(FreeWaiting)/wait_for(TO_BE,Maxt) triple in the
 * file finds an earlier one in another phase and silently inserts the brace into
 * an unrelated switch.
 *
 * Revision 1.32  2026/09/13 21:06:37  dlr
 * -8 replaces -u, and the engine choice is now per (word, rule).
 *
 * Implements DESIGN-dash8-rule-dispatch.md sections 1-6 and 12 in procrule, which
 * is the first consumer; mdxfind follows. Without -8 the byte path is byte-
 * identical to before: verified by building procrule.c 1.31 against this same
 * ruleproc.o and diffing 2,935,875 output lines from HashMob.1k x 3000 real words,
 * md5 ef6bb6f671c9e9b91eee22439c902295 both, and identical again on all three
 * encoding fixtures.
 *
 * -8 REPLACES -u. mdxfind -u is already taken -- it loads a userid file -- so -8
 * is the only spelling that can mean the same thing in both tools, which is what
 * makes "the same flag" coherent rather than a rename. Both getopt strings change,
 * the AIX getopt and the getopt_long. -u now reports an invalid option.
 *
 * BOTH COMPILERS NOW RUN FOR EVERY RULE under -8. Before, -8 skipped packrules
 * entirely, so the byte engine had no compiled form for any rule and could never
 * be selected -- which made per-pair dispatch impossible rather than merely
 * unimplemented. validrule_u32 reads the source copy ruleline1; packrules compiles
 * ruleline IN PLACE and destroys it, which is why that copy exists. A byte-
 * compiler refusal is now the UTF-32-REQUIRED TAG rather than a discard, carried
 * to the worker in struct JOB.
 *
 * Without -8 a rule the byte compiler refuses is still refused outright, which is
 * the "reject UTF-8 extensions without -8" requirement; it already worked that way
 * and is now explicit.
 *
 * DISPATCH. The word is classified AFTER the $HEX[] unwrap, never before: wrapper
 * text is pure ASCII, so classifying the raw line would call every wrapped
 * non-ASCII word ASCII and route it to the byte engine. Measured on UTF8test1,
 * 8,819 of 53,976 lines -- 16.3 percent -- are ASCII raw and non-ASCII decoded.
 * The UTF-32 engine then runs when the word is UTF-8 OR the rule requires it, and
 * the four sites that read the Utf32Rules global now read a per-pair predicate.
 *
 * UNREACHABLE PAIRS ARE COUNTED, NOT DROPPED. A word with a high byte that is not
 * valid UTF-8 cannot be decoded to UTF-32, and a rule the byte compiler refused
 * cannot run on bytes, so such a pair has no engine at all. It is skipped and
 * counted, and a non-zero count prints at end of run. Silence there would look
 * exactly like a rule that simply matched nothing.
 *
 * MEASURED against the old global -u, single-threaded, HashMob.1k:
 *   UTF8test2    52,246,490 -> 52,246,490  identical; every word is UTF-8, so the
 *                                          OR always selects UTF-32 as before
 *   NONUTF8test1          0 -> 48,321,019  the old -u silently DROPPED ALL 50,000
 *                                          invalid-UTF-8 words; they now run on
 *                                          the byte engine, which is correct for
 *                                          a byte string
 *   UTF8test1    53,113,565 -> 52,907,486  -0.4 percent, and deliberate: its ASCII
 *                                          third now takes the byte engine, so the
 *                                          UTF-32 variant of the roughly 2.31
 *                                          percent of rules that diverge on ASCII
 *                                          input is no longer emitted. That is
 *                                          section 3 of the design, chosen because
 *                                          UTF-32 costs 2.28x on ASCII input while
 *                                          the engines agree on 97.69 percent of a
 *                                          real rule file.
 *
 * Rule "u" on the 50,000 invalid words alone: old -u produced 0 candidates, this
 * produces 41,441.
 *
 * Output ordering is thread-interleaved and has always been; -t 1 is deterministic
 * and is what every comparison above used.
 *
 * Revision 1.31  2026/09/13 02:38:37  dlr
 * Make ruleproc32 agree with ruleproc, and give procrule the means to prove it.
 *
 * The UTF-32 engine had drifted from the byte engine across many of the 2026-09-11
 * extensions. Bringing them together needed a way to SEE a divergence first, which
 * procrule could not do: generate mode drops a rejected rule, an empty candidate
 * and a candidate equal to its input, and each of those hides a real difference.
 *
 * procrule gains -A, audit mode: one line per word-and-rule pair with nothing
 * suppressed, rejected rules marked :REJECT, unchanged ones :SAME, empty ones
 * :EMPTY and malformed ones :BADRULE. The markers cannot collide with a candidate
 * because any candidate containing a colon is HEX-wrapped, which is also why -A
 * forces hex encoding on. Match mode is untouched. Note the option had to be added
 * to BOTH getopt strings: the file has a getopt call for AIX and a getopt_long call
 * for everyone else, and patching only the first one leaves the flag rejected at
 * runtime on every platform that matters.
 *
 * The UTF-32 bridge in procrule now speaks applyrule's return contract. The two
 * engines number their negatives INVERSELY -- byte -1 rejected, -2 output equals
 * input, -3 bad rule, against UTF-32 -1 bad input, -2 no room, -3 rejected -- and
 * the bridge collapsed all of them to -3. That is harmless where it is used, since
 * generate mode skips every negative alike and the rule-validity gates bypass the
 * bridge through validrule_u32, but it makes the engines impossible to compare: a
 * divergence report cannot tell a rejection from a malformed rule. The bridge also
 * now returns -2 for an unchanged candidate, which the UTF-32 engine has no code
 * for, so the same no-op rule no longer reads as two different outcomes.
 *
 * Shared, in rule_ops.h, which is included by exactly the two engines: the 15-entry
 * class membership table, the byte and codepoint match macros, rule_class_byte and
 * rule_verb_opcodes. All four were local to ruleproc.c. A class that means one
 * thing in one engine and another in the other is a silent wrong answer in
 * whichever one the caller did not test. The GPU kernels keep their own generated
 * copy of the table, which no kernel includes this header to get.
 *
 * THREE BUGS in ruleproc32, each a fix the byte engine had already made:
 *
 *   Extract guarded only the start position, so an overrunning count extracted
 *   whatever was available -- john behaviour, superseded by ruling. x14 on aB3 gave
 *   B3 where the oracle leaves the word alone. Omit, immediately below it, always
 *   had the full guard and a comment stating the requirement.
 *
 *   Memory-insert discarded its offset operand, which is the same bug ruleproc.c
 *   fixed on 2026-09-11, and it clamped the count instead of rejecting. MX042 on
 *   aB3 gave aBaB33 where the oracle rejects because offset plus count exceeds what
 *   memory holds, and X042 with no memory stored no-opped where the oracle rejects.
 *
 *   Insert tested greater-than where the oracle tests greater-or-equal, so
 *   inserting at a position equal to the length silently did nothing instead of
 *   appending. i1?d on the one-cluster word x gave xx against the oracle's
 *   x-question-x-question.
 *
 * CHARACTER CLASSES implemented in ruleproc32: all ten opcodes, both syntaxes, the
 * nine class-capable verbs and the tilde prefix, including the separate opcode for
 * hashcat title-with-class, which is a different algorithm rather than john's with
 * a class test substituted. Membership comes from the one shared table. Every class
 * rule now compiles to byte-identical bytecode in the two engines.
 *
 * POSITION RANGE: pos_of accepted only 0-9 and A-Z, stopping at 35, while
 * ruleproc.c has 62 positions. That refused EVERY rule with a lowercase position
 * operand across every positional verb, not just the 3NX case that surfaced it.
 * Note this is an mdxfind extension past hashcat, which rejects Ta outright; four
 * lines of best64 use one.
 *
 * UNKNOWN VERBS are now refused by the byte engine, per operator ruling: match
 * hcrule, which rejects. The old default arm emitted an unrecognised verb as a
 * literal byte, so M2 packed as memory-store followed by a bare 0x32 that the
 * walker then read as an opcode, and 0x32 is not one. hashcat reports it as an
 * invalid or unsupported rule.
 *
 * VALIDATION. Both engines now accept and refuse the same rules and produce the
 * same output: 80-rule sweep, 616 lines each, zero divergences, with both refusing
 * exactly B, M2 and the class form of the length reject. All 13 john class forms and
 * every tilde form agree. The byte engine is unmoved: its own audit output is
 * identical before and after the shared-header move, hashcat-oracle conformance
 * holds at 284 of 284 against hashcat master's own rule engine, mixguard and nulfix
 * pass, and best64, top_500 and the HashMob files all compile to the same counts as
 * before, so the tightening drops nothing real.
 *
 * NON-ASCII is characterised rather than equalised, because the engines are meant
 * to differ there: 158 of 264 pairs agree. Reverse differs on every word, the byte
 * engine emitting a reversed byte pair that is not valid UTF-8; truncation splits
 * characters mid-sequence; case mapping works only under -u, where eszett becomes
 * SS and Greek uppercases correctly; and length rejects count clusters rather than
 * bytes. Two results confirm decisions rather than design: the class verbs agree on
 * every non-ASCII word because membership is deliberately ASCII-bounded in both,
 * and duplication agrees byte for byte including keeping emoji sequences whole.
 *
 * KNOWN LIMITS, both recorded at the code: class membership above 0xff matches only
 * the ALL and HIGH classes, so purging lowercase does not touch Greek or Cyrillic
 * under -u, and the class verbs toggle case in ASCII only. Making either
 * Unicode-general would move -u away from the oracle rather than towards it, so both
 * are decisions to take separately. The compiled streams still differ in operand
 * encoding -- positions 1-based in the byte engine against 0-based here, the
 * multi-append opcodes, and prepend operand order -- which is the next piece.
 *
 * Revision 1.30  2026/09/06 14:39:41  dlr
 * Make -Z standalone, as its usage text and man page already promised.
 *
 * It sat inside run_discovery, after the catalog build, so it was only reached once the checks demanding a rule file, a discovery target and a wordlist had passed: 'procrule -Z' -- the documented invocation -- failed with 'No rule file(s) (-r) or discovery target (-G) supplied!'. The question -Z answers concerns the catalog, not the inputs, so it now runs immediately after option parsing in its own dump_catalog(), which builds and validates the catalog itself.
 *
 * It honours -u and -C. -u matters here: the byte compiler accepts all 17,320 rules and the UTF-32 compiler 17,182, so listing them side by side shows the 138 that differ -- the distinction that made validating with the wrong compiler drop rules discovery needed. The listing goes to stdout and the summary to stderr, so it redirects cleanly.
 *
 * Revision 1.29  2026/09/06 14:07:48  dlr
 * Discovery (-G) usability: wire up the audit trail, rank the output, and survive a kill.
 *
 * -l was never connected to discovery: Linefile appears nowhere in run_discovery, so -G runs wrote an empty file however they were driven. Without word:rule:result a discovered rule cannot be checked, and truncate/extract rules reach short targets from almost any long base word -- an honest-looking positive. Both workers now emit audit records through a shared audit_line(), matching the normal-mode format including $HEX[] on the word.
 *
 * -s carried bare rule names, so a rule matching 500 times was indistinguishable from one matching once; a real run produced 48,816 rules at 1.04 matches each. It now leads with the count. -o deliberately stays bare: it is fed straight back to procrule and hashcat and must remain a valid rule file.
 *
 * -H only ever filtered Phase 2 chains; it now applies to Phase 1 singles and to both output paths.
 *
 * Progress meters wrote \r with no newline unconditionally. Redirected to a file that is one multi-kilobyte line burying the summaries, which are the valuable part. Suppressed unless stderr is a tty; -q forces quiet.
 *
 * -r was accepted with -G and silently ignored, which is how someone concludes a seed rule set was tested when it never was. It now warns.
 *
 * A run killed after Phase 1 lost everything, since all output was written at completion. SIGINT/SIGTERM now set a flag the workers check, so partial results are written through the normal path. Verified: an interrupt during Phase 2 preserved 969,473 rules and 1,988,367 audit records.
 *
 * -C restricts the catalog by rule class (case, affix, leet, shrink, order, other, or no-shrink), reusing the existing CatalogValid mechanism; length-reducing rules dominated output while explaining nothing. -Z dumps the catalog with class and validity, separating rule-absent from engine-not-matching.
 *
 * -s now marks rules whose matches involved a non-ASCII base word, answering did -u matter here with a grep rather than an investigation.
 *
 * Normal-mode output and audit trail verified byte-identical to 1.28.
 *
 * Revision 1.28  2026/09/06 12:45:34  dlr
 * Define Neon in procrule and probe for it, so 32-bit ARM links and actually uses NEON. procrule declared extern int Neon but nothing in its link defines it - the only definition is in mdxfind.c, which is a different program. Every non-ARM build compiled the reference out, so this never showed until the release started passing a real ARM value. AArch64 was safe as well, because get32_init selects get32_neon64 first and get32_neon32 is not compiled there; it is 32-bit ARM at ARM >= 7 that needs the symbol, and it failed at link with an undefined reference. The value cannot simply be defined and left zero. Neon gates the NEON hex decoder at runtime, so a bare definition would link and then always choose get32_scalar - a silent no-op of exactly the kind this file has just been corrected for. get32 is a lazy-init function pointer, so the probe goes in get32_init immediately before the choice it feeds, which needs no change to main and cannot run late. The probe reads Features from /proc/cpuinfo and looks for neon or simd, mirroring mdxfind; these are static binaries that get run on whatever board turns out to be present, so asking the kernel is better than trusting the -march they were built with. A missing or unreadable /proc/cpuinfo answers no, which costs speed and not correctness, since get32_scalar decodes the same bytes. Verified on the arm-linux-gnueabihf cross compiler: armv6, armv7 and armv8 32-bit all compile and link, where armv7 and armv8 previously failed. Intel unchanged and the 1.27 known-answer tests still pass.
 *
 * Revision 1.27  2026/09/06 05:51:51  dlr
 * Fix procrule -u matching nothing: NUL-terminate the applyrule_u32 output. utf32_to_utf8 writes a counted buffer and returns the count, so the UTF-32 engine handed back something that was not a C string, while the byte engine applyrule ends with pass[clen] = 0 and always does. Every match in procrule is a Judy STRING lookup that reads to the first NUL - JSLG(Match, ruleword) at the -m filter, at discovery phase 1 and at discovery phase 2 - and outline is malloc-ed and reused across rules and words without clearing. An unterminated candidate therefore carried the tail of whatever longer output preceded it and could not match. procrule -u -G reported 0 rules where byte mode found the rule, and procrule -u -m under-counted, 1 of 3 on a three-word known-answer test, which is the worse failure because a low count reads as a weak rule rather than a malfunction. Pure generation was unaffected, since the writer uses the returned length and never needs a terminator, which is why the engine looked healthy under -u -r. The HEX branch was unaffected too, because it rebuilds the candidate and ends with a terminator, so non-ASCII targets that route through it behaved while plain ASCII silently failed - the opposite of where anyone would look. Reserve the byte with outmax - 1 rather than rely on caller slack. Known-answer test of three words whose answer is a single append now reports 1 rule matched 3 times under -u for both -G and -m, identical to byte mode; byte mode is unchanged; rules32 conformance is 165 of 165.
 *
 * Revision 1.26  2026/09/05 02:09:21  dlr
 * Make -G honour -u, and document every option in the usage text. Discovery ran the byte engine unconditionally: phase1_worker, discover_worker and the catalog validation all called applyrule and packrules directly, so procrule -u -G silently searched in byte terms. That is worse than no benefit, because it reports zero rules, which is indistinguishable from no rule existing. A base word and its cluster-correct reversal in vocalised Arabic found NOTHING with or without -u, while the rule that explains it does exist and the engine can run it. All three sites now branch, and the catalog is validated by whichever compiler will execute it -- the two accept and refuse different sets, so validating with the wrong one drops rules discovery is about to need. Discovery asks whether ANY locale variant hits the target. The same case now finds 7 rules, each verified to produce the target, and a three-cluster case correctly narrows to 3. ASCII discovery is unchanged. The usage text was also missing six options -- u, L, M, p, B and V -- and every getopt letter is now listed.
 *
 * Revision 1.25  2026/09/05 00:16:06  dlr
 * Add -L, to pin the locale for the one case mapping with more than one right answer. Turkish and Azeri lowercase capital I to a dotless one and uppercase i to a dotted capital; nobody else does. With no way to know which is meant the engine reports that two answers exist and both are emitted, which cannot miss a candidate but is measurably wasteful: on 50,000 real dictionary words under four case rules it inflates the output by 38.7%, so 27.9% of what is generated is a locale the operator knows is wrong. Half the output of a Turkish list has the same problem in reverse. -L tr and -L az pick the Turkish mapping, -L c and -L root the other, and omitting it keeps the exhaustive default. It only ever NARROWS, so a wrong declaration costs coverage rather than producing wrong candidates. -L implies -u, because a locale means nothing to the byte engine and silently doing nothing looks exactly like an honest result. The variant bound stays re-evaluated per pass on purpose: the count is not known until the first apply reports it, so hoisting it would collapse the default to one variant.
 *
 * Revision 1.24  2026/09/04 23:04:01  dlr
 * Add -u, running the whole rule pipeline in UTF-32 via ruleproc32 instead of over bytes. Off by default, so every existing invocation keeps the byte engine and its exact output, verified byte-identical on a 1000-rule gate. Under -u a rule operand is a CODEPOINT: appending an emoji is one rule rather than four chained byte appends, reversal is codepoint-clean, and truncation cannot split a character in half. Input that is not well-formed UTF-8 dies, which is the stated contract. Rules are validated with the UTF-32 packer under -u, because the byte packer takes each operand as a single byte and was dropping multi-byte rules before the engine ever saw them; that gate needs its own validator rather than reusing the apply path, since the byte engine reads a -3 return as an invalid rule while the UTF-32 engine uses it for a candidate a rejection rule legitimately refused. A rule and word can also have more than one correct answer when a case mapping is locale-ambiguous, so the emit loop runs once per variant. The packed rule is cached on the rule TEXT: procrule reuses one buffer for successive rules, so a pointer-keyed cache silently served the first rule for every rule after it.
 *
 * Revision 1.23  2026/08/29 16:50:24  dlr
 * Fix -B falling through into -s, which created a file named after the count.
 *
 * case B set Bench and then ran on into case s with no break, so the benchmark
 * iteration count was handed to the statistics-file handler as a filename:
 *
 *   procrule -B 5     Bench = 5, then statfile = fopen("5", "wb")
 *
 * That is worse than a wrong error. It silently CREATES a zero-byte file named 5
 * in the working directory, and had the open failed it would have exited 1 while
 * reporting a stat-file problem the user never asked for. Reproduced before the
 * fix and gone after.
 *
 * Combining -B with -s was also impossible: whichever came second won, since both
 * paths ended up assigning statfile, so a benchmark run could not also write
 * statistics.
 *
 * One line, a break after the range check.
 *
 * Found by mdx-doc while reading the source to write procrule(1), not by any test
 * -- nothing exercised -B, and the fall-through is invisible unless you read the
 * two cases together. Compilers warn about implicit fall-through only with
 * -Wimplicit-fallthrough, which is not in the flags here.
 *
 * Verified after rebuild: -B 5 runs and leaves no stray file; -B 0 is still
 * rejected; -s stdout, -s stderr and -s FILE all behave as before; and -B 3 with
 * -s FILE now works together, which it could not before.
 *
 * Note for the documentation: procrule(1) as first written records this under
 * BUGS with a do-not-combine workaround. That entry is now stale and should come
 * out when the page is next touched.
 *
 * Revision 1.22  2026/04/22 22:02:53  dlr
 * Update for rule_workspace API, include mdxfind.h
 *
 * Revision 1.21  2026/04/22 18:40:49  dlr
 * Update applyrule API: add rule_workspace parameter
 *
 * Revision 1.20  2026/03/24 00:11:54  dlr
 * Replace get32 with runtime SSE2/SSSE3/NEON dispatch from mdxfind, add HasSSSE3 extern
 *
 * Revision 1.19  2026/03/17 23:49:26  dlr
 * Match MAXLINE to mdxfind.h (40KB) to prevent applyrule() output overflow.
 * ruleproc.c uses mdxfind.h MAXLINE (40KB) for internal bounds but procrule.c
 * had MAXLINE at 20KB, so applyrule() could write up to 40KB into a 20KB buffer.
 * This caused heap corruption in Phase 2 discover_worker (free(): invalid next size).
 *
 * Revision 1.18  2026/03/17 13:53:07  dlr
 * Fix buffer overflows in -G discovery mode: bounds-check HEX encoding output
 * in phase1_worker, discover_worker, and procjob (tlen*2+7 > MAXLINE+16 skips
 * the candidate). Fix chain buffer overflow in discover_worker by checking
 * accumulated length before strcpy into chainbuf.
 *
 * Revision 1.17  2026/03/16 20:49:39  dlr
 * Add -G discovery mode: find hashcat rules that transform base words into targets.
 * Phase 1: exhaustive single-rule testing (17K catalog rules, extended positions 0-Z,
 * full sXY substitutions) with lock-free per-thread wordlist slicing.
 * Phase 2: biased-random chain generation (depth 2-D) with auto-calculated sampling,
 * Bloom dedup, per-chain hit counting, output sorted by hit count (most valuable first).
 * New options: -G target_file, -D depth, -N iterations, -S sample_rate, -H min_hits.
 * Also: fast hex LUT replacing sprintf in $HEX encoding paths.
 *
 * Revision 1.16  2026/02/26 02:39:53  dlr
 * Fix SSSE3 get32: unsigned long -> uint64_t for Windows x64 LLP64 compatibility
 *
 * Revision 1.15  2026/02/23 23:08:37  dlr
 * Add -V option to display version string
 *
 * Revision 1.14  2026/02/23 23:03:10  dlr
 * Fix EOL bugs matching recent rling.c fixes: add hash_line_strip_cr() to strip embedded CR before hashing (hash/compare mismatch), fix mystrcmp/mylstrcmp newline termination checks, fix eol bounds check to use key instead of Fileinmem
 *
 * Revision 1.13  2025/11/28 18:25:57  dlr
 * Add support for base64 conversion
 *
 * Revision 1.12  2025/10/21 16:19:22  dlr
 * Add -B[count] benchmark feature
 *
 * Revision 1.11  2025/06/11 12:57:29  dlr
 * Add -s for stats output on rules/match, and -x to disable HEX output
 *
 * Revision 1.10  2025/06/11 12:38:34  dlr
 * Format line change
 *
 * Revision 1.9  2025/05/28 20:32:48  dlr
 * Multi-thread compare and generation, improve code somewhat
 *
 * Revision 1.8  2025/05/26 03:21:36  dlr
 * Improve $HEX handling.
 *
 * Revision 1.7  2025/05/26 02:05:14  dlr
 * Fix error where duplicates were not properly dropped.
 *
 * Revision 1.6  2025/05/25 23:14:18  dlr
 * Add HEX processing and -l option
 *
 * Revision 1.5  2025/05/25 18:14:04  dlr
 * Add support for multiple rule files
 *
 * Revision 1.4  2025/05/25 16:26:21  dlr
 * Added more help
 *
 * Revision 1.3  2025/05/24 03:19:34  dlr
 * Minor format changes
 *
 * Revision 1.2  2025/05/24 03:07:20  dlr
 * Added -m option, improved performance.
 *
 * Revision 1.1  2025/05/21 21:46:08  dlr
 * Initial revision
 *
 */

#include "xxh3.h"


#ifdef POWERPC
/*
#define XXH_VECTOR XXH_VSX
*/
#include <altivec.h>
#endif
#ifdef INTEL
#include <emmintrin.h>
#include <xmmintrin.h>
#endif



/* After LINELIMIT lines, threads kick in */
/* Maximume line length now 4gigabytes */
#define LINELIMIT 100000
#define MEMCHUNK (1024*1000+16)
/* Writemax is the maximum value that writev can handle */
#define WRITEMAX 2147483647

/* Bloom filter size in bits */
#define BLOOMSIZE (1LL << 30)
#define BLOOMMASK (BLOOMSIZE-1)

#define MAXCHUNK (50*1024*1024)
#define MAXRULELINE (10*1024)
#define MAXLINE (40*1024)

#include "ruleproc32.h"

/* -u: run the whole pipeline in UTF-32 rather than over bytes. Input is
 * assumed UTF-8, decoded to codepoints, the rule is interpreted against
 * codepoints, and the result is encoded back to UTF-8. Off by default, so
 * every existing invocation keeps the byte engine and its exact output. */
int Utf32Rules = 0;

/* -L: pin the locale for the one case mapping that has more than one right
 * answer -- the dotted and dotless I. Turkish and Azeri lowercase capital I to
 * a dotless one and uppercase i to a dotted capital; everyone else does
 * neither. With no way to know which is meant the engine reports that two
 * answers exist and both are emitted, which cannot miss a candidate but makes
 * 39% of the output of an English wordlist Turkish forms that can never crack
 * anything -- and half the output of a Turkish list the wrong locale.
 *
 * The operator is the only one who knows. -L only ever NARROWS: a wrong
 * declaration costs coverage rather than producing wrong candidates, and
 * leaving it off keeps the exhaustive behaviour. */
#define LOC_BOTH 0      /* emit every variant -- the default, never misses */
#define LOC_ROOT 1      /* plain i and I: everyone except tr and az */
#define LOC_TR   2      /* Turkish and Azeri */
int Utf32Locale = LOC_BOTH;

/* Bridge to the UTF-32 engine, in applyrule()'s calling convention AND its
 * return contract: length on success, -1 rejected, -2 output == input,
 * -3 malformed rule.  See the translation table at the mapping site below --
 * the two engines number their negatives inversely.
 * A line that is not well-formed UTF-8 dies here, which is the stated
 * contract -- after rule processing, what was "original" is unrecoverable.
 *
 * The packed rule is cached on the rule TEXT, not on the plainrule pointer:
 * procrule reuses one buffer for successive rules, so a pointer-keyed cache
 * silently served the FIRST rule's packed form for every rule after it. One
 * strcmp per word is nothing beside applying the rule.
 */
/* Validate a rule for the UTF-32 engine: 0 if it compiles, -1 if not.
 *
 * Separate from applyrule_u32 on purpose. procrule's byte-engine gate reads
 * applyrule() == -3 as "invalid rule", but the UTF-32 engine uses -3 for a
 * candidate a rejection rule REFUSED, which is a normal result. Reusing the
 * apply path as the gate would therefore throw away every rejection rule in
 * the file, so the gate asks only whether the rule compiles.
 */
/*
 * pick_engine - choose the engine for ONE (word, rule) pair under -8.
 *
 *   returns  1  UTF-32 engine
 *            0  byte engine
 *           -1  neither can run this pair
 *
 * The settled predicate was "valid UTF-8 word OR rule requires UTF-32", which
 * assumed every rule can run on UTF-32.  It cannot: a rule whose own text is
 * not valid UTF-8 -- `i0\xd0 i1\xb0`, inserting raw high bytes -- compiles
 * for the byte engine and is refused by utf8_to_utf32, and there are 31 such
 * rules in HashMob.100k.rule and 1 in HashMob.10k.rule.  Sending a UTF-8 word
 * to UTF-32 for one of those produced NOTHING where byte mode produced a
 * candidate: 2 candidates became 1, with no diagnostic.  So the word's class
 * states a PREFERENCE, and what the two compilers accept decides what is
 * possible; a byte-only rule falls back to the byte engine rather than
 * vanishing.
 *
 * Only the genuine dead cell is refused: the rule needs UTF-32 and the word
 * cannot be decoded into it.  Callers count those, they are not silent.
 *
 * The three dispatch sites -- generation, discovery phase 1, discovery phase 2
 * -- all call this, because when they each carried their own copy of the
 * predicate they disagreed, which is how -G came to report zero.
 */
static int pick_engine(unsigned wenc, int u32_can, int byte_can)
{
    int wide     = ((wenc & U8C_WIDE) == U8C_WIDE);
    int u32_must = (u32_can && !byte_can);

    if ((wide || u32_must) && u32_can && U8C_DECODABLE(wenc)) return 1;
    if (byte_can) return 0;
    return -1;
}

static int validrule_u32(const char *plainrule)
{
    static __thread uint32_t vr32[MAXRULELINE + 16];
    static __thread uint32_t vpk[RULE32_MAXCP];
    int rl;

    rl = utf8_to_utf32((const unsigned char *)plainrule, (int)strlen(plainrule),
                       vr32, (int)(sizeof vr32 / sizeof vr32[0]));
    if (rl < 0) return -1;
    if (packrule32(vr32, rl, vpk, (int)(sizeof vpk / sizeof vpk[0])) < 0) return -1;
    return 0;
}

static int applyrule_u32(const char *plainrule, const char *in, int inlen,
                         char *out, int outmax, int variant, int *nvariants)
{
    static __thread char cached[MAXRULELINE + 16];
    static __thread int cached_ok = 0, cached_set = 0;
    static __thread uint32_t rl32[MAXRULELINE + 16];
    static __thread uint32_t packed[RULE32_MAXCP];
    static __thread uint32_t inbuf[RULE32_MAXCP];
    static __thread uint32_t outbuf[RULE32_MAXCP];
    int rl, il, ol, bl;

    if (!cached_set || strcmp(plainrule, cached) != 0) {
        strncpy(cached, plainrule, sizeof(cached) - 1);
        cached[sizeof(cached) - 1] = 0;
        cached_set = 1;
        cached_ok = 0;
        rl = utf8_to_utf32((const unsigned char *)plainrule, (int)strlen(plainrule),
                           rl32, (int)(sizeof rl32 / sizeof rl32[0]));
        if (rl < 0) return -3;                  /* rule file not valid UTF-8 */
        if (packrule32(rl32, rl, packed, RULE32_MAXCP) < 0) return -3;
        cached_ok = 1;
    }
    if (!cached_ok) return -3;

    il = utf8_to_utf32((const unsigned char *)in, inlen, inbuf, RULE32_MAXCP);
    if (il < 0) return -3;                      /* invalid input dies */
    ol = applyrule32(packed, inbuf, il, outbuf, RULE32_MAXCP, variant, nvariants);
    /* Translate to applyrule()'s contract.  The two engines number their
     * negatives INVERSELY, which is a standing trap for any caller that treats
     * them uniformly:
     *
     *              byte applyrule()        UTF-32 applyrule32()
     *      -1      rejected                RULE32_ERR_INVALID (bad UTF-8 in)
     *      -2      output == input         RULE32_ERR_NOROOM  (caller bug)
     *      -3      bad rule                RULE32_REJECTED    (rejected)
     *
     * Collapsing all three to -3, as this bridge used to, is harmless in
     * generate mode -- `if (llen <= 0) continue` skips every negative alike --
     * and the rule-validity gates bypass the bridge entirely via
     * validrule_u32().  But it makes the two engines impossible to COMPARE:
     * a divergence report cannot tell a rejection from a malformed rule.
     * Speaking one contract is what lets procrule -A diff the two streams. */
    if (ol == RULE32_REJECTED)    return -1;    /* a rejection rule fired  */
    if (ol == RULE32_ERR_INVALID) return -3;    /* malformed rule          */
    if (ol == RULE32_ERR_NOROOM)  return -3;    /* caller sized it wrongly */
    if (ol < 0)                   return -3;    /* unknown negative        */
    bl = utf32_to_utf8(outbuf, ol, (unsigned char *)out, outmax - 1, NULL);
    if (bl < 0) return -3;
    /* -2 for an unchanged candidate, as the byte engine reports it.  The UTF-32
     * engine has no such code and returns the length, so without this the same
     * no-op rule reads as two different outcomes and every one of them shows up
     * as a false divergence. procrule's own emit path also checks this with a
     * strncmp, so output is unaffected -- it is the COMPARISON that needs it. */
    if (bl == inlen && memcmp(out, in, (size_t)bl) == 0) {
        out[bl] = 0;
        return -2;
    }
    /* NUL-terminate. utf32_to_utf8 writes a counted buffer and returns the
     * count, so without this the output is not a C string -- while the byte
     * engine's applyrule() ends with pass[clen] = 0 and always is. Every
     * match in procrule is JSLG(Match, ruleword), a Judy STRING lookup that
     * reads to the first NUL, and outline is malloc'd and reused across rules
     * and words without clearing. An unterminated candidate therefore carries
     * the tail of whatever longer output preceded it and cannot match: -G
     * reported zero rules and -m under-counted, both silently. outmax - 1
     * above reserves this byte rather than relying on the caller's slack. */
    out[bl] = 0;
    return bl;
}


/* -A engine-audit mode.  Emits one line per (word, rule) with nothing
 * suppressed, so the byte and UTF-32 engines can be compared line for line.
 * Normal generate mode drops three things that each hide a real divergence:
 * a rejected rule, an empty candidate, and a candidate equal to its input. */
int EmitAll = 0;

#define MAXRULEFILES 1024

/* noop_only: the rule line holds nothing but no-op characters -- ':', space
 * and tab -- which are exactly the characters packrules emits nothing for.
 * Such a line compiles to an empty rule, the identity.  mdxfind skips it (its
 * reader drops a line whose compiled length is 0) because the unmodified word
 * is already hashed by the search loop, and a second identity pass costs a
 * full pass over the wordlist for nothing.  procrule follows mdxfind, so the
 * two produce the same rule set from the same file.  A line that merely
 * BEGINS with ':' is a real rule -- hashcat and mdxfind both run ":c" as "c"
 * -- and is not skipped. */
static int noop_only(const char *r)
{
    return r[strspn(r, ": \t")] == 0;
}

/* Read one rule file into a freshly malloc'd text array.  Blank lines,
 * comments and a no-op-only line (see noop_only) are skipped, as mdxfind's -R
 * reader skips them, so a ':' in a multiplier file adds no product. */
static int rmul_read(const char *fn, char ***outv, int *outn)
{
    FILE *f = (strncmp(fn,"stdin",5) == 0) ? stdin : fopen(fn,"rb");
    char buf[MAXRULELINE+16], **v = NULL;
    int n = 0, cap = 0;
    if (!f) { fprintf(stderr,"Can't open -R rule file: %s\n", fn); return -1; }
    while (fgets(buf,sizeof(buf)-1,f)) {
	char *e;
	if (buf[0]=='#'||buf[0]=='\n'||buf[0]=='\r') continue;
	e = buf + strlen(buf);
	while (e > buf && (e[-1]=='\n'||e[-1]=='\r')) *--e = 0;
	if (e == buf || noop_only(buf)) continue;
	if (n >= cap) {
	    int nc = cap ? cap*2 : 256;
	    char **nv = realloc(v, (size_t)nc * sizeof(char *));
	    if (!nv) { fprintf(stderr,"Out of memory reading -R\n"); return -1; }
	    v = nv; cap = nc;
	}
	v[n] = strdup(buf);
	if (!v[n]) { fprintf(stderr,"Out of memory reading -R\n"); return -1; }
	n++;
    }
    if (f != stdin) fclose(f);
    *outv = v; *outn = n;
    return 0;
}

/* Build Rmul as the product of every -R file, left-major, space-joined.  The
 * join is what makes each product a RUNNABLE rule line: mdxfind and procrule
 * both apply the ops on a line left to right, so "l" x "$1" really is "l $1". */
static int rmul_build(void)
{
    int i;
    for (i = 0; i < RmulFileCount; i++) {
	char **v; int n, a, b, k = 0;
	char **out;
	if (rmul_read(RmulFile[i], &v, &n) < 0) return -1;
	if (n == 0) {
	    fprintf(stderr,"-R rule file %s has no usable rules\n", RmulFile[i]);
	    return -1;
	}
	if (!Rmul) { Rmul = v; RmulCount = n; continue; }
	out = malloc((size_t)RmulCount * (size_t)n * sizeof(char *));
	if (!out) { fprintf(stderr,"Out of memory forming -R product\n"); return -1; }
	for (a = 0; a < RmulCount; a++) {
	    /* An inline comment in the left rule would comment out the right
	     * one once joined; rule_join_len cuts it (ruleproc.c). */
	    int la = rule_join_len(Rmul[a], (int)strlen(Rmul[a]));
	    for (b = 0; b < n; b++) {
		size_t l = (size_t)la + 1 + strlen(v[b]) + 1;
		out[k] = malloc(l);
		if (!out[k]) { fprintf(stderr,"Out of memory forming -R product\n"); return -1; }
		snprintf(out[k], l, "%.*s %s", la, Rmul[a], v[b]);
		k++;
	    }
	}
	for (a = 0; a < RmulCount; a++) free(Rmul[a]);
	free(Rmul);
	for (b = 0; b < n; b++) free(v[b]);
	free(v);
	Rmul = out; RmulCount = k;
    }
    return 0;
}

#define MAXLINEPERCHUNK (MAXCHUNK/2/8)
#define RINDEXSIZE (MAXLINEPERCHUNK)
struct LineInfo {
    unsigned int offset;
    unsigned int len;
} *Readindex;
static int Cacheindex;
char *Readbuf;

struct RuleSort {
    uint64_t count;
    char *rule;
} *FinalRules;


struct WorkUnit {
    struct WorkUnit *next;
    lock *wulock;
    char **Sortlist;
    uint64_t ssize,count,start,end;
} *WUList;


struct Freq {
    uint32_t count,len;
    char *key;
} *Freq;
uint64_t *Histogram;
uint64_t FreqSize;

struct Infiles {
    FILE *fi;
    char *fn;
    uint64_t line;
    char *Buffer;
    size_t size, curpos, end, eof, unique, dup;
    char *curline;
    uint64_t curlen;
} *Infile;

struct InHeap {
    struct Infiles *In;
};

struct JOB {
    struct JOB *next;
    uint64_t start,end;
    int startline, numline;
    char *readbuf, *fn;
    char *plainrule,*inrule;
    int rule_u32;      /* 1 = byte compiler refused it; UTF-32 only */
    int rule_u32ok;    /* 1 = the UTF-32 compiler accepts it at all         */
    int rule_byteok;   /* 1 = the byte compiler accepts it at all           */
    struct WorkUnit *wu;
    struct LineInfo *readindex;
    int func;
} *Jobs;


#define JOB_COUNT 1
#define JOB_DEDUPE 2
#define JOB_GENHASH 3
#define JOB_MATCH 4
#define JOB_DONE 99

struct JOB *FreeHead, **FreeTail;
struct JOB *WorkHead, **WorkTail;
struct WorkUnit *WUHead, **WUTail;

lock *FreeWaiting,*WorkWaiting, *WUWaiting;
lock *Currem_lock, *ReadBuf0, *ReadBuf1;
lock *Common_lock, *Rule_lock;

char *Dupe_fn;

uint64_t Currem_global,Unique_global,Write_global, Occ_global;
uint64_t Maxdepth_global, Maxlen_global, Minlen_global;
uint64_t Line_global, HashPrime, HashMask, HashSize;
uint64_t Matchtot, Matchhits, Rulehits;
/* -E: rules apply to the LOCAL PART of an email address; the domain is
 * rejoined onto each candidate immediately after the rule.  mdxfind spells
 * this the same way.  -A was not available: it has been procrule's audit mode
 * since long before this existed, and procrule's own 1.30/1.31 history records
 * what breaking a deployed letter costs.  E, I, K, O, Q, T and Y are the only
 * letters free in BOTH tools; E is the only one of those with a mnemonic.
 * See PLAN-email-address-mode.md section 4.4. */
int EmailLocal;

/* Length of the local part: the offset of the first '@', or the whole word if
 * there is none.  Byte 0x40 cannot occur inside a multi-byte UTF-8 sequence --
 * lead bytes are 0xC2 and above, continuations 0x80 to 0xBF -- so scanning the
 * bytes is exactly as correct as scanning codepoints, and -8 needs no variant
 * of this.  Returns n unchanged when -E is off, so call sites have one path. */
static inline int el_head_of(const char *w, int n)
{
    const char *a;
    if (!EmailLocal) return n;
    a = memchr(w, '@', (size_t)n);
    return a ? (int)(a - w) : n;
}

/* Append the domain el_head_of() split off.  k/klen is the UNTOUCHED input
 * word -- procrule never truncates it, so no stash buffer is needed, which is
 * the whole reason this is three lines here and a per-thread buffer would have
 * been wrong.  p/n is the candidate being finished; returns its new length.
 *
 * This runs IMMEDIATELY after the apply, not deferred the way mdxfind defers
 * to its key-axis seam, and that difference is required rather than stylistic:
 * the no-op checks at the discovery sites compare wlen against the result
 * length, and the -m lookup is a Judy STRING lookup on the finished candidate.
 * Defer the rejoin past either and the no-op test compares a local-only length
 * against a full one -- discarding every candidate or none -- while -m would be
 * handed a bare local to look up in a list of whole addresses. */
static inline int el_join(const char *k, int klen, int h, char *p, int n)
{
    int t = klen - h;
    if (!EmailLocal || t <= 0 || n < 0) return n;
    memcpy(p + n, k + h, (size_t)t);
    n += t;
    p[n] = 0;
    return n;
}
int Maxt, Workthread, ProcMode, LenMatch, IsSorted, DoDebug, NoHEX;
int64_t Bench;

/* Discovery mode (-G) globals */
char *DiscoverFile;
int MaxDepth = 3;
int64_t MaxIter = 10000000;
Pvoid_t FoundRules;
char **HotRuleList;
int HotRuleCount;
char **PairList;	/* Phase 2a: every ordered pair of these is tested */
int PairCount;
int *CatalogPick;	/* indices of usable catalog rules, for random draws */
int CatalogPickCount;
uint64_t ChainCompileFail;	/* Phase 2 chains neither compiler accepted */
int AffixDerived;	/* pure append/prepend chains were derived, not searched */
char **CatalogRules;
int CatalogCount;
char **PackedCatalog;	/* pre-packed rule buffers for Phase 1 workers */
/* Discovery validity is PER (word, rule) PAIR, because the engine is chosen by
 * the word: a byte-routed word needs a compiled PackedCatalog[] entry, a
 * UTF-8 word needs the UTF-32 compiler's blessing, and those are not the same
 * question.  CatalogValid stays "usable by at least one engine" -- it gates the
 * work loop and -C/-Z -- and these two say which. */
char *CatalogByte;	/* byte compiler accepted: PackedCatalog[i] is compiled */
char *CatalogU32;	/* UTF-32 compiler accepted (only consulted under -8)    */
int *CatalogValid;	/* 1 = valid rule, 0 = skip */
double SampleRate = -1.0; /* -S: Phase 2 word sampling rate (%), -1 = auto */
int MinHits = 0;	/* -H: minimum hit count to keep a rule (0 = keep all) */
int Quiet = 0;		/* -q: suppress progress meters; summaries still print */
int ShowProgress = 1;	/* computed: !Quiet && stderr is a terminal */
int DumpCatalog = 0;	/* -Z: print the built-in rule catalog and exit */
char *RuleClassSpec = NULL; /* -C: restrict the catalog to these classes */
volatile sig_atomic_t Interrupted = 0; /* set by SIGINT/SIGTERM during -G */

struct ChainResult {
    char *chain;
    uint64_t hits;
};

struct DiscoverArg {
    int id;
    int64_t iters;
    int64_t pair_start, pair_end;	/* Phase 2a: PairList pairs to test */
    uint32_t seed;
    struct ChainResult *results;
    int nresults;
    int alloc_results;
};

struct Phase1Arg {
    int id;
    uint64_t start, end;
    uint64_t *hits;
    uint8_t *hi;	/* per-rule: a match came from a non-ASCII base word */
    uint64_t total_hits;
};



int _dowildcard = -1; /* enable wildcard expansion for Windows */

#ifdef MAXPATHLEN
#define MDXMAXPATHLEN (MAXPATHLEN)
#else
#define MDXMAXPATHLEN 5000
#endif



char *Fileinmem, *Fileend;
uint64_t Filesize;
uint64_t WorkUnitLine, WorkUnitSize, MaxMem;
char **Sortlist;
FILE *Linefile, *Fo;
Pvoid_t MRule, Match;
Pvoid_t MRuleHi;	/* rules with at least one non-ASCII base word */

struct Memscale {
    double size, scale;
    char *name;
} Memscale[] = {
{1024,1, "bytes"},
{1024*1024,1024, "kbytes"},
{1024LL*1024L*1024L,1024L*1024L, "Mbytes"},
{1024LL*1024L*1024L*1024L,1024L*1024L*1024L, "Gbytes"},
{1024LL*1024L*1024L*1024L*1024L,1024LL*1024L*1024L*1024L,"Tbytes"}
};

struct Hashsizes {
    uint64_t size,prime;
} Hashsizes[] = {
{2048,1543},
{4096,3079},
{8192,6151},
{16384,12289},
{32768,24593},
{65536,49157},
{131072,98317},
{262144,196613},
{524288,393241},
{1048576,786433},
{2097152,1572869},
{4194304,3145739},
{8388608,6291469},
{16777216,12582917},
{33554432,25165843},
{67108864,50331653},
{134217728,100663319},
{268435456,201326611},
{536870912,402653189},
{1073741824,805306457},
{2147483648L,1610612741L},
{0,0}
};


struct Linelist {
    struct Linelist *next;
} *Linel;

struct Linelist **HashLine;


int Dedupe = 1, DropCR = 1;
int DoCommon = 0, SortOut = 0;
uint64_t *Common, *Bloom;
#define Commonset(offset) {__sync_or_and_fetch(&Common[(uint64_t)(offset)/64],(uint64_t)1L << ((uint64_t)(offset) & 0x3f)); }
#define Bloomset(offset) (__sync_fetch_and_or(&Bloom[(uint64_t)(offset)/64],(uint64_t)1L << ((uint64_t)(offset) & 0x3f)) & ((uint64_t)1L <<((uint64_t)(offset) & 0x3f)))
#define Commontest(offset) (Common[(uint64_t)(offset)/64] & (uint64_t)1L << ((uint64_t)(offset) & 0x3f))

/*
 * MarkD(pointer to char*, 64 bit value)
 * MarkD marks a particular entry in the Sortlist array as being a "deleted"
 * line, by setting the most significant bit of the address.  This is not
 * portable, but saves memory.  The validity of the use of this bit is
 * tested for in main, by checking the range of memory used to store the
 * file read in.
 */
uint64_t inline _MarkD(uint64_t *ptr, uint64_t val) {
    uint64_t p = *ptr;
    *ptr |= val;
    return(p);
}
#define MarkDeleted(line) _MarkD((uint64_t *)&Sortlist[line],0x8000000000000000L)




/*
 * get32: hex string to binary conversion — runtime dispatched.
 * Same implementation as mdxfind: SSSE3, SSE2, scalar, ARM NEON paths.
 */
static int get32_init(char *iline, unsigned char *dest, int len);
static int (*get32)(char *iline, unsigned char *dest, int len) = get32_init;

/* Scalar implementation — works everywhere */
static int get32_scalar(char *iline, unsigned char *dest, int len) {
  unsigned char c1, c2, *line = (unsigned char *)iline;
  int cnt = 0;
  while (cnt < len) {
     c1 = trhex[line[0]];
     c2 = trhex[line[1]];
     if (c1 > 15 || c2 > 15) break;
     *dest++ = (c1 << 4) | c2;
     line += 2;
     cnt++;
  }
  return (cnt);
}

#ifndef NOTINTEL
/* SSE2 implementation — comparison-based, no pshufb needed */
static int get32_sse2(char *iline, unsigned char *dest, int len) {
  unsigned char c1, c2, *line = (unsigned char *)iline;
  int cnt = 0;
  const __m128i ch_0 = _mm_set1_epi8('0');
  const __m128i ch_9 = _mm_set1_epi8('9');
  const __m128i ch_A = _mm_set1_epi8('A');
  const __m128i ch_F = _mm_set1_epi8('F');
  const __m128i ch_a = _mm_set1_epi8('a');
  const __m128i ch_f = _mm_set1_epi8('f');
  const __m128i off_digit = _mm_set1_epi8('0');
  const __m128i off_upper = _mm_set1_epi8('A' - 10);
  const __m128i off_lower = _mm_set1_epi8('a' - 10);
  while (cnt + 8 <= len) {
      __m128i input = _mm_loadu_si128((const __m128i *)line);
      __m128i ge_0 = _mm_cmpgt_epi8(input, _mm_sub_epi8(ch_0, _mm_set1_epi8(1)));
      __m128i le_9 = _mm_cmpgt_epi8(_mm_add_epi8(ch_9, _mm_set1_epi8(1)), input);
      __m128i is_digit = _mm_and_si128(ge_0, le_9);
      __m128i ge_A = _mm_cmpgt_epi8(input, _mm_sub_epi8(ch_A, _mm_set1_epi8(1)));
      __m128i le_F = _mm_cmpgt_epi8(_mm_add_epi8(ch_F, _mm_set1_epi8(1)), input);
      __m128i is_upper = _mm_and_si128(ge_A, le_F);
      __m128i ge_a = _mm_cmpgt_epi8(input, _mm_sub_epi8(ch_a, _mm_set1_epi8(1)));
      __m128i le_f = _mm_cmpgt_epi8(_mm_add_epi8(ch_f, _mm_set1_epi8(1)), input);
      __m128i is_lower = _mm_and_si128(ge_a, le_f);
      __m128i is_valid = _mm_or_si128(is_digit, _mm_or_si128(is_upper, is_lower));
      int inv_mask = _mm_movemask_epi8(_mm_cmpeq_epi8(is_valid, _mm_setzero_si128()));
      __m128i nibbles = _mm_or_si128(
          _mm_and_si128(is_digit, _mm_sub_epi8(input, off_digit)),
          _mm_or_si128(
              _mm_and_si128(is_upper, _mm_sub_epi8(input, off_upper)),
              _mm_and_si128(is_lower, _mm_sub_epi8(input, off_lower))));
      __m128i packed = _mm_or_si128(
          _mm_and_si128(_mm_slli_epi16(nibbles, 4), _mm_set1_epi16(0x00F0)),
          _mm_srli_epi16(_mm_and_si128(nibbles, _mm_set1_epi16(0x0F00)), 8));
      packed = _mm_and_si128(packed, _mm_set1_epi16(0x00FF));
      packed = _mm_packus_epi16(packed, _mm_setzero_si128());
      if (inv_mask == 0) {
          _mm_storel_epi64((__m128i *)dest, packed);
          cnt += 8; dest += 8; line += 16;
      } else {
          int valid_bytes = __builtin_ctz(inv_mask) / 2;
          uint64_t r;
          _mm_storel_epi64((__m128i *)&r, packed);
          memcpy(dest, &r, valid_bytes);
          cnt += valid_bytes; dest += valid_bytes; line += valid_bytes * 2;
          break;
      }
  }
  while (cnt < len) {
     c1 = trhex[line[0]]; c2 = trhex[line[1]];
     if (c1 > 15 || c2 > 15) break;
     *dest++ = (c1 << 4) | c2; line += 2; cnt++;
  }
  return (cnt);
}

/* SSSE3 implementation — pshufb LUT */
__attribute__((target("ssse3")))
static int get32_ssse3(char *iline, unsigned char *dest, int len) {
  unsigned char c1, c2, *line = (unsigned char *)iline;
  int cnt = 0;
  const __m128i sub_lut = _mm_setr_epi8(0,0,0,0x30,0x37,0,0x57,0, 0,0,0,0,0,0,0,0);
  const __m128i hi_valid = _mm_setr_epi8(0,0,0,1,2,0,4,0, 0,0,0,0,0,0,0,0);
  const __m128i lo_valid = _mm_setr_epi8(1,0x07,0x07,0x07,0x07,0x07,0x07,1, 1,1,0,0,0,0,0,0);
  const __m128i lomask = _mm_set1_epi8(0x0F);
  const __m128i pack_hi = _mm_set1_epi16(0x00F0);
  const __m128i pack_lo = _mm_set1_epi16(0x0F00);
  const __m128i compact = _mm_setr_epi8(0,2,4,6,8,10,12,14, -1,-1,-1,-1,-1,-1,-1,-1);
  while (cnt + 8 <= len) {
      __m128i input = _mm_loadu_si128((const __m128i *)line);
      __m128i hi = _mm_and_si128(_mm_srli_epi16(input, 4), lomask);
      __m128i lo = _mm_and_si128(input, lomask);
      __m128i nibbles = _mm_sub_epi8(input, _mm_shuffle_epi8(sub_lut, hi));
      __m128i vcheck = _mm_and_si128(_mm_shuffle_epi8(hi_valid, hi), _mm_shuffle_epi8(lo_valid, lo));
      int inv_mask = _mm_movemask_epi8(_mm_cmpeq_epi8(vcheck, _mm_setzero_si128()));
      __m128i packed = _mm_or_si128(
          _mm_and_si128(_mm_slli_epi16(nibbles, 4), pack_hi),
          _mm_srli_epi16(_mm_and_si128(nibbles, pack_lo), 8));
      __m128i result = _mm_shuffle_epi8(packed, compact);
      if (inv_mask == 0) {
          _mm_storel_epi64((__m128i *)dest, result);
          cnt += 8; dest += 8; line += 16;
      } else {
          int valid_bytes = __builtin_ctz(inv_mask) / 2;
          uint64_t r;
          _mm_storel_epi64((__m128i *)&r, result);
          memcpy(dest, &r, valid_bytes);
          cnt += valid_bytes; dest += valid_bytes; line += valid_bytes * 2;
          break;
      }
  }
  while (cnt < len) {
     c1 = trhex[line[0]]; c2 = trhex[line[1]];
     if (c1 > 15 || c2 > 15) break;
     *dest++ = (c1 << 4) | c2; line += 2; cnt++;
  }
  return (cnt);
}
#endif /* !NOTINTEL */

#if defined(ARM) && defined(__aarch64__)
static int get32_neon64(char *iline, unsigned char *dest, int len) {
  unsigned char c1, c2, *line = (unsigned char *)iline;
  int cnt = 0;
  const uint8x16_t sub_lut = {0,0,0,0x30,0x37,0,0x57,0, 0,0,0,0,0,0,0,0};
  const uint8x16_t hi_valid = {0,0,0,1,2,0,4,0, 0,0,0,0,0,0,0,0};
  const uint8x16_t lo_valid = {1,7,7,7,7,7,7,1, 1,1,0,0,0,0,0,0};
  const uint8x16_t lomask = vdupq_n_u8(0x0F);
  while (cnt + 8 <= len) {
    uint8x16_t input = vld1q_u8(line);
    uint8x16_t hi = vandq_u8(vshrq_n_u8(input, 4), lomask);
    uint8x16_t lo = vandq_u8(input, lomask);
    uint8x16_t vcheck = vandq_u8(vqtbl1q_u8(hi_valid, hi), vqtbl1q_u8(lo_valid, lo));
    uint8x16_t vzero = vceqq_u8(vcheck, vdupq_n_u8(0));
    uint64_t reject = vgetq_lane_u64(vreinterpretq_u64_u8(vzero), 0) |
                       vgetq_lane_u64(vreinterpretq_u64_u8(vzero), 1);
    uint8x16_t nibbles = vsubq_u8(input, vqtbl1q_u8(sub_lut, hi));
    uint16x8_t wide = vreinterpretq_u16_u8(nibbles);
    uint16x8_t pk = vorrq_u16(vshlq_n_u16(vandq_u16(wide, vdupq_n_u16(0x000F)), 4), vshrq_n_u16(wide, 8));
    uint8x8x2_t uzp = vuzp_u8(vget_low_u8(vreinterpretq_u8_u16(pk)), vget_high_u8(vreinterpretq_u8_u16(pk)));
    if (reject == 0) { vst1_u8(dest, uzp.val[0]); cnt += 8; dest += 8; line += 16; }
    else {
      uint8_t vzbuf[16]; int vb = 0, k; vst1q_u8(vzbuf, vzero);
      for (k = 0; k < 16; k += 2) { if (vzbuf[k] || vzbuf[k+1]) break; vb++; }
      if (vb > 0) { uint8_t rb[8]; vst1_u8(rb, uzp.val[0]); memcpy(dest, rb, vb); cnt += vb; dest += vb; line += vb * 2; }
      break;
    }
  }
  while (cnt < len) { c1 = trhex[line[0]]; c2 = trhex[line[1]]; if (c1 > 15 || c2 > 15) break; *dest++ = (c1 << 4) | c2; line += 2; cnt++; }
  return (cnt);
}
#elif defined(ARM) && ARM >= 7
static int get32_neon32(char *iline, unsigned char *dest, int len) {
  unsigned char c1, c2, *line = (unsigned char *)iline;
  int cnt = 0;
  if (Neon) {
    const uint8x8_t sub_lut_lo = {0,0,0,0x30,0x37,0,0x57,0}, sub_lut_hi = {0,0,0,0,0,0,0,0};
    const uint8x8_t hi_valid_lo = {0,0,0,1,2,0,4,0}, hi_valid_hi = {0,0,0,0,0,0,0,0};
    const uint8x8_t lo_valid_lo = {1,7,7,7,7,7,7,1}, lo_valid_hi = {1,1,0,0,0,0,0,0};
    const uint8x8_t lomask = vdup_n_u8(0x0F);
    uint8x8x2_t sub_tbl = {{sub_lut_lo, sub_lut_hi}}, hiv_tbl = {{hi_valid_lo, hi_valid_hi}}, lov_tbl = {{lo_valid_lo, lo_valid_hi}};
    while (cnt + 4 <= len) {
      uint8x8_t input = vld1_u8(line);
      uint8x8_t hi = vand_u8(vshr_n_u8(input, 4), lomask), lo = vand_u8(input, lomask);
      uint8x8_t vcheck = vand_u8(vtbl2_u8(hiv_tbl, hi), vtbl2_u8(lov_tbl, lo));
      uint64_t check64; vst1_u8((uint8_t *)&check64, vceq_u8(vcheck, vdup_n_u8(0)));
      uint8x8_t nibbles = vsub_u8(input, vtbl2_u8(sub_tbl, hi));
      uint16x4_t wide = vreinterpret_u16_u8(nibbles);
      uint16x4_t pk = vorr_u16(vshl_n_u16(vand_u16(wide, vdup_n_u16(0x000F)), 4), vshr_n_u16(wide, 8));
      uint8_t rb[8]; vst1_u8(rb, vreinterpret_u8_u16(pk));
      if (check64 == 0) { dest[0]=rb[0]; dest[1]=rb[2]; dest[2]=rb[4]; dest[3]=rb[6]; cnt+=4; dest+=4; line+=8; }
      else {
        uint8_t vzbuf[8]; int vb=0, k; vst1_u8(vzbuf, vceq_u8(vcheck, vdup_n_u8(0)));
        for (k=0; k<8; k+=2) { if (vzbuf[k]||vzbuf[k+1]) break; vb++; }
        for (k=0; k<vb; k++) dest[k]=rb[k*2]; cnt+=vb; dest+=vb; line+=vb*2; break;
      }
    }
  }
  while (cnt < len) { c1 = trhex[line[0]]; c2 = trhex[line[1]]; if (c1 > 15 || c2 > 15) break; *dest++ = (c1 << 4) | c2; line += 2; cnt++; }
  return (cnt);
}
#endif

#if defined(ARM) && ARM >= 7 && !defined(__aarch64__)
/* NEON is optional on 32-bit ARM, so ask the kernel rather than assume it from
 * the -march the binary was built with: these are static builds that get run
 * on whatever the board turns out to be. Mirrors the probe in mdxfind.c. A
 * missing or unreadable /proc/cpuinfo answers no, which costs speed and not
 * correctness -- get32_scalar decodes the same bytes. */
static int neon_probe(void) {
  FILE *fi;
  char cline[512];
  int found = 0;

  fi = fopen("/proc/cpuinfo", "r");
  if (!fi) return (0);
  while (fgets(cline, sizeof(cline), fi)) {
    if (strstr(cline, "Features")) {
      if (strstr(cline, "neon") || strstr(cline, "simd"))
        found = 1;
      break;
    }
  }
  fclose(fi);
  return (found);
}
#endif

/* Lazy-init dispatcher */
static int get32_init(char *iline, unsigned char *dest, int len) {
#ifndef NOTINTEL
  if (HasSSSE3) get32 = get32_ssse3;
  else get32 = get32_sse2;
#elif defined(ARM) && defined(__aarch64__)
  get32 = get32_neon64;
#elif defined(ARM) && ARM >= 7
  Neon = neon_probe();
  get32 = Neon ? get32_neon32 : get32_scalar;
#else
  get32 = get32_scalar;
#endif
  return get32(iline, dest, len);
}

/* Fast byte-to-hex lookup table: hexlut[byte] gives two ASCII hex chars */
static const char hexlut[512] =
    "000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f"
    "202122232425262728292a2b2c2d2e2f"
    "303132333435363738393a3b3c3d3e3f"
    "404142434445464748494a4b4c4d4e4f"
    "505152535455565758595a5b5c5d5e5f"
    "606162636465666768696a6b6c6d6e6f"
    "707172737475767778797a7b7c7d7e7f"
    "808182838485868788898a8b8c8d8e8f"
    "909192939495969798999a9b9c9d9e9f"
    "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
    "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
    "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
    "d0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
    "e0e1e2e3e4e5e6e7e8e9eaebecedeeef"
    "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

char b64[]       = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* encodeblock - encode 3 8-bit binary bytes as 4 '6-bit' characters */
void encodeblock(unsigned char in[], char out[], int len) {
  out[0] = b64[in[0] >> 2];
  out[1] = b64[((in[0] & 0x03) << 4) | ((in[1] & 0xf0) >> 4)];
  out[2] = (unsigned char) (len > 1 ? b64[((in[1] & 0x0f) << 2) | ((in[2] & 0xc0) >> 6)] : '=');
  out[3] = (unsigned char) (len > 2 ? b64[in[2] & 0x3f] : '=');
  out[4] = '\0';
}

/* encode - base64 encode a stream, adding padding if needed */
int b64_encode(char *clrstr, char *b64dst, int inlen) {
  unsigned char in[3];
  char *out;
  int i, len = 0, outlen = 0;
  int j = 0;

  b64dst[0] = '\0';
  out = b64dst;
  while (inlen) {
    len = 3;
    if (inlen < len)
      len = inlen;
    in[0] = in[1] = in[2] = 0;
    for (i = 0; i < len; i++) {
      in[i] = (unsigned char) clrstr[j++];
    }
    if (len) {
      encodeblock(in, out, len);
      out += 4;
      outlen += 4;
    }
    inlen -= len;
  }
  *out = 0;
  return (outlen);
}





/*
 * prstr prints a \n terminated string, or up to n characters
 */

void prstr(char *s, int n) {
     uint64_t RC = (uint64_t)(s) & 0x7fffffffffffffffL;
     if (s != (char *)RC) fprintf(stderr,"(deleted) ");
     s = (char *)RC;
     while (n-- && *s != '\n') {if (*s >= ' ' && *s < 0x7f) fputc(*s++,stderr); else fprintf(stderr,"0x%02x",*s);}
     fputc(*s,stderr);
}

#ifdef __MACH__
#include <mach/clock.h>
#include <mach/mach.h>
#endif
void current_utc_time(struct timespec *ts) {
#ifdef __MACH__ // OS X does not have clock_gettime, use clock_get_time
    clock_serv_t cclock;
    mach_timespec_t mts;
    host_get_clock_service(mach_host_self(), CALENDAR_CLOCK, &cclock);
    clock_get_time(cclock, &mts);
    mach_port_deallocate(mach_task_self(), cclock);
    ts->tv_sec = mts.tv_sec;
    ts->tv_nsec = mts.tv_nsec;
#else
    clock_gettime(CLOCK_REALTIME, ts);
#endif
}

/*
 * findeol(pointer, length)
 *
 * findeol searches for the next eol character (\n, 0x0a) in a string
 *
 * The Intel version uses SSE to process 64 bits at a time.  This only
 * is able to work because I ensure that the Fileinmem buffer has adequate
 * space (16 bytes) following it to ensure that reading past the end won't
 * read memory not available and cause a fault.
 *
 * This is important to the operation of this program, and care should be
 * taken to ensure that the performance of this function is kept fast
 */

#if !defined(POWERPC) && !defined(INTEL)
#define findeol(a,b) memchr(a,10,b)
#endif

#ifdef POWERPC
#define findeol(a,b) memchr(a,10,b)
#endif

#ifdef INTEL
inline char *findeol(char *s, int64_t l) {
  unsigned int align, res, f;
  __m128i cur, seek;

  if (l <=0) return (NULL);

  seek = _mm_set1_epi8('\n');
  align = ((uint64_t) s) & 0xf;
  s = (char *) (((uint64_t) s) & 0xfffffffffffffff0L);
  cur = _mm_load_si128((__m128i const *) s);
  res = _mm_movemask_epi8(_mm_cmpeq_epi8(seek, cur)) >> align;

  f = ffs(res);
  res <<= align;
  if (f && (f <= l))
    return (s + ffs(res) - 1);
  s += 16;
  l -= (16 - align);

  while (l >= 16) {
    cur = _mm_load_si128((__m128i const *) s);
    res = _mm_movemask_epi8(_mm_cmpeq_epi8(seek, cur));
    f = ffs(res);
    if (f)
      return (s + f - 1);
    s += 16;
    l -= 16;
  }
  if (l > 0) {
    cur = _mm_load_si128((__m128i const *) s);
    res = _mm_movemask_epi8(_mm_cmpeq_epi8(seek, cur));
    f = ffs(res);
    if (f && (f <= l)) {
      return (s + f - 1);
    }
  }
  return (NULL);
}
#endif

    
/* get_nprocs
 *
 * Returns the available number of threads that this program has access to
 * and this value is used to set the number of simultaneous work threads
 * for large files.
 */
#ifdef _SC_NPROCESSORS_ONLN
#ifdef MACOSX
#include <sys/sysctl.h>
int get_nprocs() {
    int numCPUs;
    size_t len = sizeof(numCPUs);
    int mib[2] = { CTL_HW, HW_NCPU };
    if (sysctl(mib, 2, &numCPUs, &len, NULL, 0))
      return 1;
    return numCPUs;
}
#else
int get_nprocs() {
    int numCPUs;
    numCPUs = sysconf(_SC_NPROCESSORS_ONLN);
    if (numCPUs <=0)
      numCPUs = 1;
    return(numCPUs);
}
#endif
#endif
#ifdef SPARC
#ifndef AIX
int get_nprocs() { return(1); }
#endif
#endif
#ifdef _WIN32
#include <windows.h>

int get_nprocs() {
    SYSTEM_INFO SysInfo;
    ZeroMemory(&SysInfo,sizeof(SYSTEM_INFO));
    GetSystemInfo(&SysInfo);
    return SysInfo.dwNumberOfProcessors;
}
#endif



/*
 * commify takes a large integer (long long), and returns a char *
 * to a static space with commas inserted to make large numbers more
 * readable.
 */
static char Commify[128];
char *commify(uint64_t source) {
  char temp[128];
  char *s, *d;
  int len, targlen, x;

  sprintf(temp, "%"PRIu64, source);
  len = strlen(temp);
  targlen = len + ((len - 1) / 3);
  d = &Commify[targlen];
  s = &temp[len];
  *d-- = *s--;
  for (x = 1; x <= len && d >= Commify; x++) {
    *d-- = *s--;
    if ((x % 3) == 0 && x && d >= Commify)
      *d-- = ',';
  }
  return (Commify);
}

/*
 * hash_line_strip_cr - compute XXH3 hash with \r characters stripped.
 *
 * The comparison functions (mystrcmp/mylstrcmp) skip \r characters,
 * so two lines differing only in embedded \r compare as equal.
 * The hash must be consistent: lines that compare equal must hash equal.
 * Fast path (no \r in line) calls XXH3_64bits directly.
 */
static uint64_t hash_line_strip_cr(const char *key, int64_t llen) {
    if (llen <= 0)
	return XXH3_64bits(key, 0);
    if (!memchr(key, '\r', llen))
	return XXH3_64bits(key, llen);
    /* Strip \r matching comparison behavior: if byte is \r, take next byte */
    char smallbuf[4096];
    char *buf = (llen <= (int64_t)sizeof(smallbuf)) ? smallbuf : malloc(llen);
    const unsigned char *src = (const unsigned char *)key;
    const unsigned char *end = src + llen;
    int64_t newlen = 0;
    unsigned char c;
    while (src < end) {
	c = *src++;
	if (c == '\r' && src < end)
	    c = *src++;
	buf[newlen++] = c;
    }
    uint64_t hash = XXH3_64bits(buf, newlen);
    if (buf != smallbuf) free(buf);
    return hash;
}

/*
 * mystrcmp compares two \n-terminated strings
 * Just like strcmp, but instead of nul termination...
 */
int mystrcmp(const char *a, const char *b) {
  const unsigned char *s1 = (const unsigned char *) a;
  const unsigned char *s2 = (const unsigned char *) b;
  unsigned char c1, c2;
      do
	{
	  c1 = (unsigned char) *s1++;
	  if (c1 == '\r')
	      c1 = (unsigned char) *s1++;
	  c2 = (unsigned char) *s2++;
	  if (c2 == '\r')
	      c2 = (unsigned char) *s2++;
	  if (c1 == '\n')
	    return (c2 == '\n') ? 0 : -1;
	  if (c2 == '\n')
	    return 1;
	}
      while (c1 == c2);
      return c1 - c2;
}

int mylstrcmp(const char *a, const char *b) {
  const unsigned char *s1 = (const unsigned char *) a;
  const unsigned char *s2 = (const unsigned char *) b;
  unsigned char c1, c2;
  int len, ilen = LenMatch;
  if (ilen == 0) {
      do
	{
	  c1 = (unsigned char) *s1++;
	  if (c1 == '\r')
	      c1 = (unsigned char) *s1++;
	  c2 = (unsigned char) *s2++;
	  if (c2 == '\r')
	      c2 = (unsigned char) *s2++;
	  if (c1 == '\n')
	    return (c2 == '\n') ? 0 : -1;
	  if (c2 == '\n')
	    return 1;
	}
      while (c1 == c2);
      return c1 - c2;
  } else {
      len = 0;
      do
	{
	  c1 = (unsigned char) *s1++;
	  if (c1 == '\r')
	      c1 = (unsigned char) *s1++;
	  c2 = (unsigned char) *s2++;
	  if (c2 == '\r')
	      c2 = (unsigned char) *s2++;
	  if (c1 == '\n')
	    return (c2 == '\n') ? 0 : -1;
	  if (c2 == '\n')
	    return 1;
	}
      while (c1 == c2 && ++len < ilen);
      return c1 - c2;
  }
}


/*
 * comp1 compares two Sortline[] strings, and removes the "deleted"
 * bit in case one or more of the strings are in the deleted state.
 */
int comp1(const void *a, const void *b) {
    char *a1 = *((char **)a);
    char *b1 = *((char **)b);
    a1 = (char *)((uint64_t)a1 & 0x7fffffffffffffffL);
    b1 = (char *)((uint64_t)b1 & 0x7fffffffffffffffL);
    return(mystrcmp(a1,b1));
}
/*
 * comp2 compares a key against the (potentially deleted) Sortline[] entry
 * it removes the deleted bit before comparison
 */
int comp2(const void *a, const void *b) {
    char *a1 = (char *)a;
    char *b1 = (char *)(((uint64_t)*((char **)b)) & 0x7fffffffffffffffL);
    return(mylstrcmp(a1,b1));
}
/* comp3 compares the addresses pointed to by the Sortline[] array.
 * This is used to sort the array back into input-file line order, but also
 * moves all of the deleted lines to the end.
 */
int comp3(const void *a, const void *b) {
    uint64_t a1 = (uint64_t)(*((char **)a));
    uint64_t b1 = (uint64_t)(*((char **)b));
    if (a1 > b1) return(1);
    if (a1 < b1) return(-1);
    return(0);
}


/*
 * comp5 is used for the frequency analysis. The sort here
 * does double duty, in that there can be "gaps" in the frequency
 * table structure, because it is processed with many threads.
 * If all words in the list are unique, there will be no gaps
 * If there are, comp5 helps to sort them to the end of the list
 * by looking for null pointers
 */
int comp5(const void *a, const void *b) {
    struct Freq *a1 = (struct Freq *)a;
    struct Freq *b1 = (struct Freq *)b;
    if (!a1->key || !b1->key) {
	if (!a1->key) return(1);
	if (!b1->key) return(-1);
	return(0);
    }
    if (a1->count < b1->count) return(1);
    if (a1->count > b1->count) return(-1);
    return(mystrcmp(a1->key,b1->key));
}


/*
 * MDXALIGN forces the process to start on an appropriate boundary.  Windows
 * gets picky about the offset of a particular thread function
 */
#ifdef MDX_BIT32
#ifndef NOTINTEL
#define MDXALIGN __attribute__((force_align_arg_pointer))
#else
#define MDXALIGN
#endif
#else
#define MDXALIGN
#endif

/*
 * procjob is the main processing thread function.  It runs as a separate
 * thread, and up to Maxt threads can be running simultaneously.
 * In most cases, jobs are pulled from the head of the WorkWaiting
 * list, processed, and then the job is returned to the FreeWaiting list.
 * The exception is JOB_DONE, which stays on the head of the list, to
 * allow a single job to terminate all of the active procjob threads.
 *
 * JOB_COUNT is the first operation called. It finds each line in the file
 * and returns Sortlist[]-style entries into a buffer (which is temporarily
 * allocated from the remove-file-read-buffers).  This is done so that
 * Sortlist can be allocated from contiguous space, making realloc much
 * cheaper (both on time and memory). Large numbers of lines can then
 * expands the Sortlist until the whole file is processed.  The test
 * cases for rling have hundreds of millions of lines, or billions.  This
 * is also the process that removes Windows-style (\r\n) line termination
 * from the input file.
 *
 * JOB_GENHASH generates the hash table for groups of lines.  This
 * use a compare-and-swap method of locking the linked list built from the
 * hash table, rather than a global lock on the hash table, improving
 * performance somewhat.  It is a linked list, however, and is searched
 * sequentially.
 *
 * JOB_DONE leaves the job on the work list, and terminates the thread.
 */

MDXALIGN void procjob(void *dummy) {
    struct JOB *job;
    struct WorkUnit *wu, *wulast, *wunext;
    struct Linelist *cur, *next, *last;
    char **sorted, *key, *newline, *eol;
    char *Workline, *Workline2, *Workline3, *outline, *linebuf;
    char *s,*d,*ruleword;
    char *cache;
    int cachepos,cachemax = MAXLINE*3;;
    uint64_t x, unique, occ, rem,thisnum, crc, index, j, RC, COM, thisend;
    int64_t tlen, llen, wlen, maxdepth, minlen, maxlen, bench;
    int el_h;   /* -E: local-part length of the current word */
    int res, curline, numline, ch, delflag, outcount;
    int issorted;
    struct timespec starttime,curtime;
    double wtime;
    Word_t *PV;

    Workline = malloc(MAXLINE+16);
    Workline2 = malloc(MAXLINE+16);
    Workline3 = malloc(MAXLINE+16);
    outline = malloc(MAXLINE+16);
    linebuf = malloc(MAXLINE*3 + 16);
    cache = malloc(cachemax + 16);
    struct rule_workspace *rule_ws = malloc(sizeof(struct rule_workspace));
    if (!cache || !Workline || !Workline2 || !Workline3 || !outline || !linebuf || !rule_ws) {
        fprintf(stderr,"Out of memory in procjob\n");
	exit(1);
    }
    cachepos = 0;
    while (1) {
        possess(WorkWaiting);
	wait_for(WorkWaiting, NOT_TO_BE, 0);
	job = WorkHead;
	if (!job || job->func == 0) {
	    fprintf(stderr,"Job null - exiting\n");
	    exit(1);
	}
	if (job->func == JOB_DONE) {
	    release(WorkWaiting);
	    return;
	}
	WorkHead = job->next;
	if (WorkHead == NULL)
	    WorkTail = &WorkHead;
	twist(WorkWaiting, BY, -1);
	job->next = NULL;

	switch(job->func) {
	    case JOB_COUNT:
	        wu = job->wu;
		j = wu->count = 0;
		index = job->start;
		wu->start = index;
		minlen = (uint32_t) -1L;
		maxlen = 0;
		issorted = IsSorted;
		do {
		    newline = &Fileinmem[index];
		    wu->Sortlist[j++] = newline;
		    eol = findeol(newline,job->end-index);
		    if (!eol)
		       eol = &Fileinmem[job->end];
		    llen = eol - newline;
		    index += llen + 1;
		    if (llen > maxlen) maxlen = llen;
		    if (llen < minlen) minlen = llen;
		    if (index >= job->end || j >= wu->ssize) {
		        wu->count = j;
		        wu->end = index;
			possess(WUWaiting);
			possess(wu->wulock);
			wu->next = NULL;
			for (wulast = NULL, wunext = WUHead; wunext; wulast=wunext,wunext = wunext->next)
			    if (wu->start < wunext->start)
			        break;
			if (wunext == NULL) {
			    *WUTail = wu;
			    WUTail = &(wu->next);
			} else {
			   if (wulast == NULL) {
			       WUHead = wu;
			       wu->next = wunext;
			    } else {
			        if (WUTail == &(wunext->next)) {
				    *WUTail = wu;
				    WUTail = &(wu->next);
				} else {
				    wu->next = wunext;
				    wulast->next = wu;
				}
			    }
			}
			twist(wu->wulock, BY, +1);
			twist(WUWaiting,BY,+1);
			possess(wu->wulock);
			wait_for(wu->wulock,TO_BE,0);
			release(wu->wulock);
			wu->start = index;
			j = wu->count = 0;
		    }
		    if (issorted) {
			if (index < job->end && mystrcmp(newline,&Fileinmem[index]) > 0) {
			    issorted = 0;
			    while (issorted != IsSorted)
				__sync_val_compare_and_swap(&IsSorted,IsSorted,issorted);
			}
		    }
		} while (index < job->end);
		while (maxlen > Maxlen_global)
		    __sync_val_compare_and_swap(&Maxlen_global,Maxlen_global,maxlen);
		while (minlen < Minlen_global)
		    __sync_val_compare_and_swap(&Minlen_global,Minlen_global,minlen);
		break;

	    case JOB_DEDUPE:
		key = Sortlist[job->start];
		unique = 1; rem =0;
		for (index=job->start+1; index < job->end; index++) {
		    if (mylstrcmp(key,Sortlist[index]) == 0) {
			rem++;
			MarkDeleted(index);
		    } else {
			unique++;
			key = Sortlist[index];
		    }
		}
		__sync_add_and_fetch(&Currem_global,rem);
		__sync_add_and_fetch(&Unique_global,unique);
		break;


	    case JOB_GENHASH:
		occ = unique = rem = 0;
		maxdepth = 0;
	        ch = Dedupe;
		if (HashMask) {
		    int lastp = 99, progress;
		    for (index = job->start; index < job->end; index++) {
			if (ShowProgress && job->start == 0){
			    progress = (index*100)/job->end;
			    if (progress != lastp) {
				lastp = progress;
				fprintf(stderr,"%c%c%c%c%3d%%",8,8,8,8,progress);fflush(stderr);
			    }
			}
			key = Sortlist[index];
			eol = findeol(key,Fileend-key);
			if (!eol) eol = Fileend;
			if (eol > key && eol[-1] == '\r') eol--;
			llen = eol - key;
			crc =  hash_line_strip_cr(key,llen);
			j = crc & HashMask;
		        next = &Linel[index];
		        next->next = HashLine[j];
			if (!next->next && __sync_bool_compare_and_swap(&HashLine[j],next->next,next)) {
			    unique++;occ++;
			    continue;
			}
			delflag =  (((uint64_t)Sortlist[index]) & 0x8000000000000000L) ? 1 : 0;
			for (x=0,last = cur = HashLine[j]; !delflag && cur; x++) {
			    if (ch) {
				res = comp2(key,&Sortlist[cur - Linel]);
				if (res == 0) {
				    delflag = 1;
				    MarkDeleted(index);
				    rem++;
				    break;
				}
			    }
			    last = cur;
			    cur = cur->next;
			}
			if (x > maxdepth) maxdepth = x;
			if (!delflag) {
			    next->next = NULL;
			    while (last) {
			        if (__sync_bool_compare_and_swap(&last->next,next->next,next))
				break;
				last = last->next;
			    }
			    unique++;
			}
		    }
		} else {
		    int lastp = 99, progress;
		    for (index = job->start; index < job->end; index++) {
			if (ShowProgress && job->start == 0){
			    progress = (index*100)/job->end;
			    if (progress != lastp) {
				lastp = progress;
				fprintf(stderr,"%c%c%c%c%3d%%",8,8,8,8,progress);fflush(stderr);
			    }
			}
			key = (char *)((uint64_t)Sortlist[index] & 0x7fffffffffffffffL);
			eol = findeol(key,Fileend-key);
			if (!eol) eol = Fileend;
			if (eol > key && eol[-1] == '\r') eol--;
			llen = eol - key;
			crc =  hash_line_strip_cr(key,llen);
			j = crc % HashPrime;
		        next = &Linel[index];
		        next->next = HashLine[j];
			if (!next->next && __sync_bool_compare_and_swap(&HashLine[j],next->next,next)) {
			    unique++;occ++;
			    continue;
			}
			delflag =  (((uint64_t)Sortlist[index]) & 0x8000000000000000L) ? 1 : 0;
			for (x=0,last = cur = HashLine[j]; !delflag && cur; x++) {
			    if (ch) {
				res = comp2(key,&Sortlist[cur - Linel]);
				if (res == 0) {
				    delflag = 1;
				    MarkDeleted(index);
				    rem++;
				    break;
				}
			    }
			    last = cur;
			    cur = cur->next;
			}
			if (x > maxdepth) maxdepth = x;
			if (!delflag) {
			    next->next = NULL;
			    while (last) {
			        if (__sync_bool_compare_and_swap(&last->next,next->next,next))
				break;
				last = last->next;
			    }
			    unique++;
			}
		    }

		}
		if (maxdepth > Maxdepth_global) {
		    while (!__sync_bool_compare_and_swap(&Maxdepth_global,Maxdepth_global,maxdepth));
		}
		__sync_add_and_fetch(&Currem_global, rem);
		__sync_add_and_fetch(&Unique_global, unique);
		__sync_add_and_fetch(&Occ_global, occ);
		break;



	    case JOB_MATCH:
		cachepos = 0;
		int use_u32 = 0;   /* per (word, rule), set after the unwrap below */
		for (index = job->start; index < job->end; index++) {
		    delflag =  (((uint64_t)Sortlist[index]) & 0x8000000000000000L) ? 1 : 0;
		    if (delflag) continue;
		    key = (char *)((uint64_t)Sortlist[index] & 0x7fffffffffffffffL);
		    eol = findeol(key,Fileend-key);
		    if (!eol) eol = Fileend;
		    if (eol > key && eol[-1] == '\r') eol--;
		    wlen = llen = eol - key;
		    el_h = wlen;
		    if (Bench) {
			strncpy(Workline,key,wlen);
			Workline[wlen] = 0;	/* -B prints it with %s */
		    }
		    if (wlen > 5 && strncmp(key, "$HEX[", 5) == 0) {
			wlen = llen = get32(key+5,(unsigned char *)Workline,wlen-6);
			key = Workline;
			key[wlen] = 0;
		    }
		    /* Classify the word AFTER the $HEX[] unwrap, never before: the wrapper
		     * text is pure ASCII, so classifying the raw line would call every
		     * wrapped non-ASCII word ASCII and route it to the byte engine.
		     * Measured on UTF8test1.txt: 8,819 of 53,976 lines (16.3%) are ASCII
		     * raw and non-ASCII decoded. */
		    /* -E: split here, after the $HEX[] unwrap, so the '@' is found
		     * in the decoded bytes.  llen becomes the local-part length and
		     * drives every apply below; wlen stays the whole word, which is
		     * what the rejoin and the no-op comparisons need. */
		    el_h = el_head_of(key, wlen);
		    llen = el_h;
		    {
			/* -E classifies the LOCAL PART, matching what mdxfind's
			 * reader now does.  Engine choice can change the result for
			 * a locale-ambiguous case mapping, so classifying different
			 * bytes in the two tools would be an ORACLE divergence, not
			 * a performance detail. */
			unsigned wenc = classify_utf8(key, (size_t)el_h);
			if (Utf32Rules) {
			    int e = pick_engine(wenc, job->rule_u32ok, job->rule_byteok);
			    if (e < 0) {
				/* Rule needs UTF-32 and the word cannot be decoded
				 * into it.  Unreachable by EITHER engine -- skip and
				 * COUNT, so the size of the gap is visible at end of
				 * run. */
				__atomic_fetch_add(&Unreachable, 1L, __ATOMIC_RELAXED);
				continue;
			    }
			    use_u32 = e;
			} else {
			    use_u32 = 0;   /* no -8: byte engine only */
			}
		    }
			 /* A UTF-32 rule can have more than one correct answer for one
			  * rule and word, when a case mapping is locale-ambiguous -- `l` on
			  * a Turkish dotted I is the standing example. The engine reports
			  * how many variants exist rather than silently picking one, so
			  * emit each. The byte engine always reports one, so this loop runs
			  * exactly once and its output is unchanged. llen is restored every
			  * pass because applyrule overwrites it with the RESULT length. */
			 {
			  int u32var, u32nvar = 1, u32inlen = llen;
			  int u32first = (Utf32Locale == LOC_TR) ? 1 : 0;
			  /* The bound is re-evaluated every pass on purpose: u32nvar is
			   * still 1 until the first apply reports otherwise, so hoisting
			   * it would silently collapse the default to one variant. */
			  for (u32var = u32first;
			       u32var < (Utf32Locale == LOC_BOTH ? u32nvar : u32first + 1);
			       u32var++) {
			   llen = u32inlen;
		    if (Bench) {
    			current_utc_time(&starttime);
			for (bench=0; bench < Bench; bench++) 
			    tlen = use_u32
			    	? applyrule_u32(job->plainrule,key,llen,outline,MAXLINE-(wlen-el_h),u32var,&u32nvar)
			    	: applyrule(key,outline,llen,job->inrule,rule_ws);
			tlen = el_join(key, wlen, el_h, outline, tlen);
    			current_utc_time(&curtime);
			wtime = (double) curtime.tv_sec + (double) (curtime.tv_nsec) / 1000000000.0;
			wtime -= (double) starttime.tv_sec + (double) (starttime.tv_nsec) / 1000000000.0;
			wtime *= 1000000000.0/(double)Bench;
		        fprintf(stderr,"%.4f ns for len %" PRId64 ", \"%s\" rule: %s\n",wtime,llen,Workline,job->plainrule);
			llen = tlen;
		    } else {
		        llen = use_u32
		        	? applyrule_u32(job->plainrule,key,llen,outline,MAXLINE-(wlen-el_h),u32var,&u32nvar)
		        	: applyrule(key,outline,llen,job->inrule,rule_ws);
		        llen = el_join(key, wlen, el_h, outline, llen);
		    }
		    /* -A: nothing suppressed, one line per (word, rule).  The
		     * markers cannot collide with a candidate: any candidate
		     * containing ':' is $HEX[]-wrapped, so no ordinary output line
		     * begins with ':' -- which is why -A forces hex encoding on.
		     * Match mode is deliberately unaffected. */
		    if (EmitAll && !Matchtot) {
			/* Distinct markers per return code.  Conflating them is
			 * actively misleading: the byte engine returns -2 for
			 * output == input, which is NOT a rejection, while the
			 * UTF-32 engine has no -2 at all and returns the unchanged
			 * word instead.  Normalise :SAME against "emitted the input"
			 * when comparing the two. */
			const char *tok = (llen == 0) ? ":EMPTY\n"
					: (llen == -1) ? ":REJECT\n"
					: (llen == -2) ? ":SAME\n"
					: (llen == -3) ? ":BADRULE\n"
					: (llen < 0)   ? ":NEG\n" : NULL;
			if (tok) {
			    int tl = (int)strlen(tok);
			    if ((cachepos + tl) > cachemax) {
				fwrite(cache,cachepos,1,Fo);
				cachepos = 0;
			    }
			    memmove(cache+cachepos,tok,tl);
			    cachepos += tl;
			    continue;
			}
		    } else {
			if (llen <= 0) continue;
			if ((wlen == llen) && strncmp(key,outline,wlen) == 0)
			    continue;
		    }
		    for (delflag=0,x=0,s=outline; NoHEX == 0 && x< llen; s++,x++) {
		        if ((signed char)(*s) < '!' || *s == ':') {
		            delflag =1;
			    break;
			}
		    }
		    ruleword = outline;
		    if (delflag) {
			/* HEX output is 5 + llen*2 + 2 bytes; skip if it won't fit */
			if (llen * 2 + 7 > MAXLINE + 16) continue;
			memcpy(Workline2,"$HEX[",5);
			d = Workline2 + 5;
		        for (x=0,s=outline; x < llen; x++,s++,d += 2) {
			    *(unsigned short *)d = *(unsigned short *)&hexlut[((unsigned char)*s)*2];
			}
			*d++=']';
			*d = 0;
			llen = d-Workline2;
			ruleword = Workline2;
		    }
		    if (Matchtot) {
			JSLG(PV,Match,(uint8_t *)ruleword);
			if (PV) {
			    if (Linefile) {
			        for (delflag=x=0,s=key; NoHEX ==0 && x < wlen; x++,s++) {
				    if ((signed char)(*s) < '!' || *s == ':') {
					delflag =1;
					break;
				    }
				}
				if (delflag) {
				    memcpy(linebuf,"$HEX[",5);
				    d = linebuf + 5;
				    for (x=0,s=key; x < wlen; x++,s++,d += 2) {
					*(unsigned short *)d = *(unsigned short *)&hexlut[((unsigned char)*s)*2];
				    }
				    *d++=']';
				} else {
				    strncpy(linebuf,key,wlen);
				    d = linebuf + wlen;
				}
				*d++ = ':';
				for (s = job->plainrule,x=0; *s && x < MAXLINE; s++,x++) {
				    if (*s == '\r' || *s == '\n') break;
				    *d++ = *s;
				}
				*d++ = ':';
				strncpy(d,ruleword,llen);
				d+=llen;
				*d++ = '\n';
				fwrite(linebuf,d-linebuf,1,Linefile);
			    }
			    possess(Rule_lock);
			    if (DoDebug > 1) {
				fprintf(stderr,"Match for \"");
				fwrite(key,wlen,1,stderr);
				fprintf(stderr,"\" to \"%s\"\n",ruleword);
				fprintf(stderr,"Rule: %s\n",job->plainrule);
			    }
			    JSLI(PV,MRule,(uint8_t *)job->plainrule);
			    if (!PV) {
			       fprintf(stderr,"Out of memory processing matches\n");
			       exit(1);
			    }
			    if (*PV == 0) Rulehits++;
			    *PV = *PV + +1;
			    Matchhits++;
			    /* -s non-ascii: the same test discovery applies, a base
			     * word holding a byte at or above 0x80. */
			    for (x = 0; x < wlen; x++)
				if ((unsigned char)key[x] >= 0x80) break;
			    if (x < wlen) {
				JSLI(PV, MRuleHi, (uint8_t *)job->plainrule);
				if (!PV) {
				   fprintf(stderr,"Out of memory processing matches\n");
				   exit(1);
				}
				*PV = 1;
			    }
			    release(Rule_lock);
			    /* The matched candidate goes to the output stream, as
			     * in generate mode; -l carries word:rule:result. */
			    if ((cachepos + llen + 1) > cachemax) {
				fwrite(cache,cachepos,1,Fo);
				cachepos = 0;
			    }
			    memmove(cache+cachepos,ruleword,llen);
			    cachepos += llen;
			    cache[cachepos++] = '\n';
			}
		    } else {
			ruleword[llen]='\n';
			if ((cachepos + llen + 1) > cachemax) {
			    fwrite(cache,cachepos,1,Fo);
			    cachepos = 0;
			}
			memmove(cache+cachepos,ruleword,llen+1);
			cachepos += llen + 1;
		    }
			  }
			 }
		}
		if (cachepos) {
		    fwrite(cache,cachepos,1,Fo);
		    cachepos = 0;
		}
	    	break;
	    default:
	        fprintf(stderr,"Unknown job function: %d\n",job->func);
		exit(1);
	}
	job->func = 0;
	possess(FreeWaiting);
	*FreeTail = job;
	FreeTail = &(job->next);
	twist(FreeWaiting, BY, +1);
    }
}

/*
 * filljob is used to supply data to the JOB_COUNT operation of the procjob.
 *
 * It is run as a separate thread in order to make the mainline code as
 * simple as possible - this just fills the WorkWaiting list with
 * data blocks for the JOB_COUNT function, and when it is out of data,
 * waits for the queue to drain and exits.
 */
MDXALIGN void filljob(void *dummy) {
    struct JOB *job;
    uint64_t work,filesize;
    uint64_t index;
    char *eol, *thisline;
    int issorted;


    IsSorted = issorted = 1;
    filesize = Filesize;
    work = 0;
    while (work < filesize) {
	possess(FreeWaiting);
	wait_for(FreeWaiting, NOT_TO_BE,0);
	job = FreeHead;
	FreeHead = job->next;
	if (FreeHead == NULL) FreeTail = &FreeHead;
	twist(FreeWaiting, BY, -1);
	job->next = NULL;
	job->func = JOB_COUNT;
	job->start = work;
	job->end = work + WorkUnitLine;
	if (job->end >= filesize) {
	    job->end = filesize;
	} else {
	    eol = findeol(&Fileinmem[job->end],filesize-job->end);
	    if (!eol || eol > &Fileinmem[filesize]) {
		job->end = filesize;
	    } else {
		if (issorted) {
		    for (index=job->end-1; index > job->start; index--) {
			if (Fileinmem[index] == '\n') {
			    index++;
			    break;
			}
		    }
		    if (mystrcmp(&Fileinmem[index],eol+1) > 0) {
			issorted = 0;
			while (issorted != IsSorted)
			    __sync_val_compare_and_swap(&IsSorted,IsSorted,issorted);
		    }
		}
		job->end = (eol-Fileinmem) + 1;
	    }
	}
	work = job->end;
	if (Workthread < Maxt) {
	    launch(procjob,NULL);
	    Workthread++;
	}
	possess(WorkWaiting);
	*WorkTail = job;
	WorkTail = &(job->next);
	twist(WorkWaiting,BY,+1);
    }
    possess(FreeWaiting);
    wait_for(FreeWaiting, TO_BE, Maxt);
    release(FreeWaiting);
    possess(Common_lock);
    twist(Common_lock,TO,+1);
    return;
}


/*
 * cacheline is called from main, and reads the input file into buffers
 * By double-buffering, and using locks to keep track of the buffer
 * usage, it is able to keep the input data busy.  It breaks each
 * buffer into "lines", by looking for the eol (\n).  If there is a
 * Windows-style eol (\r\n), this is changed to \n\n, and the length
 * reduced by one.
 *
 * While the input file lines are truly "any length", the remove file
 * lines are limited to a bit less than half the buffer size in length.
 * So, if the buffers are 50 megabytes, then the maximum line length permitted
 * is around 25 megabytes.
 *
 * In practice, I doubt this will affect anyone, but it is something to
 * be aware of
 */
unsigned int cacheline(FILE *fi,char **mybuf,struct LineInfo **myindex) {
    char *curpos,*readbuf, *f;
    static unsigned int nextline;
    unsigned int dest, curline,len, Linecount, rlen;
    struct LineInfo *readindex;
    int cacheindex;
    static char *Lastleft;
    static int Lastcnt;
    int curcnt, curindex, doneline, x;

    cacheindex = Cacheindex;
    curpos = Readbuf;
    readindex = Readindex;
    if (cacheindex) {
        possess(ReadBuf1);
	wait_for(ReadBuf1, TO_BE,0);
	release(ReadBuf1);
	curpos += MAXCHUNK/2;
	readindex += RINDEXSIZE;
    } else {
        possess(ReadBuf0);
	wait_for(ReadBuf0, TO_BE,0);
	release(ReadBuf0);
    }
    readbuf = curpos;
    curcnt = 0;
    Linecount = 0;
    *mybuf = readbuf;
    *myindex = readindex;
    if (Lastcnt) {
        memmove(curpos,Lastleft,Lastcnt);
	curcnt = Lastcnt;
	curpos += Lastcnt;
	Lastcnt = 0;
	Lastleft = NULL;
    }
    curindex = 0;
    x = 0;
    while (!feof(fi)) {
	x = fread(curpos,1,(MAXCHUNK/2)-curcnt-1,fi);
	if (x >0) {
	    f = findeol(curpos,x-1);
	    if (f) break;
	} else
	   x = 0;
    }
    curpos = readbuf;
    curcnt += x;

    while (curindex < curcnt) {
	readindex[Linecount].offset = curindex;
	len = 0;
	doneline = 0;
	f = findeol(&curpos[curindex],curcnt-curindex-1);
	if (f) {
	    doneline = 1;
	    rlen = len = f - &curpos[curindex];
	    if (len > 0 && f[-1] == '\r') {
	        f[-1] = '\n';
		rlen--;
	    }
	    if (rlen < 0) rlen = 0;
	    readindex[Linecount].len = rlen;
	    curpos[curindex+rlen] = '\n';
	    curindex += len + 1;
	} else {
	    if (feof(fi)) {
	        curpos[curcnt] = '\n';
		rlen = len = (curcnt - curindex);
		if (rlen < 0) rlen = 0;
		if (rlen > 0 && curpos[curindex+rlen-1] == '\n') rlen--;
		if (rlen > 0 && curpos[curindex+rlen-1] == '\r') rlen--;
		if (rlen < 0) rlen = 0;
		readindex[Linecount].len = rlen;
		if (rlen < MAXLINE) {Linecount++; doneline = 1;}
		break;
	    }
	    Lastleft = &curpos[curindex];
	    Lastcnt = curcnt - curindex;
	    if (Lastcnt >= MAXLINE) {
		Lastcnt = 0;
	    }
	    break;
	}
	if (len >= MAXLINE) continue;
	if (doneline) {
	    if (++Linecount >= RINDEXSIZE) {
	        if (curindex < curcnt) {
		    Lastleft = &curpos[curindex];
		    Lastcnt = curcnt - curindex;
		}
		break;
	    }
	}
    }
    Cacheindex ^= 1;
    return(Linecount);
}



/*
 * heapcmp is used to compare two values on the "remove list" heap
 * It puts the lowest value on the top, and sorts files which are
 * at eof to the bottom of the heap
 */
int heapcmp(const void *a, const void *b) {
    struct InHeap *a1 = (struct InHeap *)a;
    struct InHeap *b1 = (struct InHeap *)b;
    if (a1->In->eof || b1->In->eof) {
	if (a1->In->eof && b1->In->eof)
	    return (0);
        if (a1->In->eof) return(1);
	return(-1);
    }
    if (a1->In->curlen == 0 || b1->In->curlen == 0) {
	if (a1->In->curlen < b1->In->curlen) return(1);
	if (a1->In->curlen > b1->In->curlen) return(-1);
	return(0);
    }
    return(mystrcmp(a1->In->curline,b1->In->curline));
}

/*
 * A classic, but still effective.
 * reheap takes an array arranged as a heap, and ensures that the lowest
 * value is always at position 0 in the array.  This permits high
 * performance for the rli2 function, regardless of how many files contain the
 * sorted remove data.  As items are removed from the top of the heap (using
 * getnextline, a single call to reheap will ensure that the "next" higher
 * value is present on the top of the heap.
 */
void reheap(struct InHeap *InH, int cnt)
{
    struct InHeap tmp;
    int child, parent;

    parent = 0;
    while ((child = (parent*2)+1) < cnt) {
        if ((child+1) < cnt && heapcmp(&InH[child],&InH[child+1]) >0)
            child++;
        if (heapcmp(&InH[child],&InH[parent]) < 0) {
            tmp = InH[child];InH[child]=InH[parent];InH[parent]=tmp;
            parent = child;
        } else break;
    }
}

/*
 * getnextline processes an Infiles structure pointer, by
 * 1. getting the next '\n' terminated line from the buffer
 * 2. if there is not enough data in the buffer, moving the
 *    last line, and what is available of the current line, to
 *    the top of the buffer, adjusting counts, and reading the
 *    opened file to fill the buffer.
 * 3. Removing any '\r' immediately proceeding the '\n', and adjusting
 *    the line length.  Note that the length it returns includes the
 *    '\n', so the minimum line length is 1, not 0.  A 0 line
 *    length means that there is no more data, and should also have
 *    the eof flag set.  This is redundant (setting the flag and returning
 *    0 length line), and you should probably just drop the eof flag.
 * 4. If Dedupe is set, this also skips (and counts) duplicate lines.
 * 5. This also checks file order.  If lines are not in lexically sorted
 *    order, then the program will abend, and display the out-of-order
 *    lines and line numbers.
 * 6. If a line appears which is > half the buffer size (more or less),
 *    then the program abends, and the user is encouraged to use a larger
 *    buffer.
 */
void getnextline(struct Infiles *infile) {
    char *lastline,*eol;
    int lastlen, offset, len, res;
    do {
	if (infile->curpos >= infile->end && infile->eof) {
	    infile->curlen = 0;
	    return;
	}
	lastline = infile->curline;
	lastlen = infile->curlen;
	infile->curline = &infile->Buffer[infile->curpos];
	eol = findeol(infile->curline,infile->end - infile->curpos);
	if (!eol) { /* Can't find eol? */
	    offset = lastline - infile->Buffer;
	    len = &infile->Buffer[infile->end]-lastline;
	    memmove(infile->Buffer,lastline,len);
	    lastline -= offset;
	    infile->curline -= offset;
	    infile->curpos -= offset;
	    infile->end -= offset;
	    len = fread(&infile->Buffer[infile->end],1,infile->size-infile->end,infile->fi);
	    infile->end += len;
	    infile->Buffer[infile->end] = '\n';
	    if (len == 0)
		infile->eof = feof(infile->fi);
	    eol = findeol(infile->curline,infile->end - infile->curpos);
	    if (!eol) {
		if (infile->end >= infile->curpos)
		    eol = &infile->Buffer[infile->end];
		else
		    eol = infile->curline;
	    }
	}
	infile->curlen = eol - infile->curline +1;
	if (infile->curpos >= infile->end) {
	    infile->curlen = 0;
	    infile->eof = feof(infile->fi);
	    return;
	}
	infile->line++;
	infile->curpos +=  infile->curlen;
	if (eol > infile->curline && eol[-1] == '\r') {
	    eol[-1] = '\n'; infile->curlen--;
	}
	if (infile->curlen == 0)
	    infile->eof = feof(infile->fi);
	else {
	    if (infile->curlen > ((infile->size/2)-5)) {
		fprintf(stderr,"Line %"PRIu64" in \"%s\" is too long at %"PRIu64"\n",infile->line,infile->fn,infile->curlen);
		fprintf(stderr,"Increase the memory available using -M\n");
		fprintf(stderr,"Memory is set to %"PRIu64", so try -M %"PRIu64"\n",MaxMem, 2*MaxMem);
		exit(1);
	    }
	    res = mylstrcmp(lastline,infile->curline);
	    if (res > 0) {
		fprintf(stderr,"File \"%s\" is not in sorted order at line %"PRIu64"\n",infile->fn,infile->line);
		fprintf(stderr,"Line %"PRIu64": ",infile->line-1);prstr(lastline,lastlen);
		fprintf(stderr,"Line %"PRIu64": ",infile->line);prstr(infile->curline,infile->curlen);
		exit(1);
	    }
	    if (res ==0) {
		infile->dup++;
	    } else
		infile->unique++;
	    if (Dedupe == 0 || res != 0) return;
	}
    } while (1);
}







int rulecomp(const void *a, const void *b) {
   struct RuleSort *a1, *b1;
   a1 = (struct RuleSort *)a;
   b1 = (struct RuleSort *)b;
   if (a1->count > b1->count) return(-1);
   if (a1->count < b1->count) return(1);
   return(0);
}



  


/*
 * xorshift32 - fast, portable PRNG for Phase 2 chain generation
 */
static inline uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return *state = x;
}

/*
 * build_rule_catalog - enumerate all single hashcat rules for discovery
 *
 * Generates ~3000-5000 rules covering:
 *   - No-arg transforms (l u c C t r d f { } [ ] k K q E h H)
 *   - Position-based ops with positions 0-9 (T D ' z Z p y Y L R + - . ,)
 *   - Character-based ops with printable ASCII ($  ^ @ e)
 *   - Position+char ops (i o) with pos 0-9 x printable chars
 *   - Common substitutions (s) - leet speak + case swaps
 *   - Position+position ops (x O *) with pos 0-9 x pos 0-9
 *
 * Skip reject rules (/ ! ( ) = % _ < > Q) and memory rules (M 4 6 X)
 */
static void build_rule_catalog(void) {
    struct rule_workspace _cat_rule_ws, *rule_ws = &_cat_rule_ws;
    int alloc = 8192;
    int count = 0;
    char **cat;
    char buf[16];
    int i, j, k;
    const char *positions = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    const char *noarg = "lucCtrdf{}[]kKqEhH";
    const char *posops = "TD'zZpyYLR+-.," ;
    const char *charops = "$^@e";
    const char *poscharops = "io";
    const char *posposops = "xO*";

    cat = malloc(alloc * sizeof(char *));
    if (!cat) {
	fprintf(stderr,"Out of memory building rule catalog\n");
	exit(1);
    }

    /* No-arg rules */
    for (i = 0; noarg[i]; i++) {
	buf[0] = noarg[i]; buf[1] = 0;
	cat[count++] = strdup(buf);
    }

    /* Position-based rules: op + position 0-9 */
    for (i = 0; posops[i]; i++) {
	for (j = 0; positions[j]; j++) {
	    buf[0] = posops[i]; buf[1] = positions[j]; buf[2] = 0;
	    cat[count++] = strdup(buf);
	}
    }

    /* Character-based rules: op + printable char (0x21-0x7e) */
    for (i = 0; charops[i]; i++) {
	for (j = 0x21; j <= 0x7e; j++) {
	    buf[0] = charops[i]; buf[1] = (char)j; buf[2] = 0;
	    cat[count++] = strdup(buf);
	}
    }

    /* Position+char rules: op + position + printable char */
    for (i = 0; poscharops[i]; i++) {
	for (j = 0; positions[j]; j++) {
	    for (k = 0x21; k <= 0x7e; k++) {
		if (count >= alloc - 1) {
		    alloc *= 2;
		    cat = realloc(cat, alloc * sizeof(char *));
		    if (!cat) {
			fprintf(stderr,"Out of memory building rule catalog\n");
			exit(1);
		    }
		}
		buf[0] = poscharops[i]; buf[1] = positions[j];
		buf[2] = (char)k; buf[3] = 0;
		cat[count++] = strdup(buf);
	    }
	}
    }

    /* Position+position rules: op + pos + pos */
    for (i = 0; posposops[i]; i++) {
	for (j = 0; positions[j]; j++) {
	    for (k = 0; positions[k]; k++) {
		if (count >= alloc - 1) {
		    alloc *= 2;
		    cat = realloc(cat, alloc * sizeof(char *));
		    if (!cat) {
			fprintf(stderr,"Out of memory building rule catalog\n");
			exit(1);
		    }
		}
		buf[0] = posposops[i]; buf[1] = positions[j];
		buf[2] = positions[k]; buf[3] = 0;
		cat[count++] = strdup(buf);
	    }
	}
    }

    /* Substitution rules (sXY): all letter/digit X → printable Y */
    {
	const char *subchars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
	int si, sj;
	for (si = 0; subchars[si]; si++) {
	    for (sj = 0x21; sj <= 0x7e; sj++) {
		if (sj == subchars[si]) continue; /* skip identity */
		if (count >= alloc - 1) {
		    alloc *= 2;
		    cat = realloc(cat, alloc * sizeof(char *));
		    if (!cat) {
			fprintf(stderr,"Out of memory building rule catalog\n");
			exit(1);
		    }
		}
		buf[0] = 's'; buf[1] = subchars[si]; buf[2] = (char)sj; buf[3] = 0;
		cat[count++] = strdup(buf);
	    }
	}
    }

    CatalogRules = cat;
    CatalogCount = count;
}


/*
 * phase1_worker - Phase 1 thread function
 *
 * Each thread owns a slice of the base wordlist and iterates ALL catalog
 * rules against it.  No per-rule synchronization barrier — each worker
 * runs independently for the entire phase, keeping its word slice hot
 * in cache while the small packed rule stays in L1.
 *
 * Per-rule hit counts are accumulated in a thread-local array and
 * aggregated by the main thread after join.
 */
/*
 * discovery_signal - note an interrupt and let the workers wind down
 *
 * A run stopped partway used to lose everything: all output was written after
 * both phases, so a kill at 110 seconds -- with Phase 1 already complete --
 * left empty -o, -s and -l files.  The handler only sets a flag; the workers
 * check it, return, and the normal output path then writes whatever was found.
 * Nothing is written from signal context.
 */
static void discovery_signal(int sig)
{
    (void)sig;
    Interrupted = 1;
}

/*
 * rule_class - classify a catalog rule by its leading opcode
 *
 * There is no class metadata in the catalog, but the filter mechanism already
 * exists (CatalogValid), so classification only has to decide which entries to
 * clear.  The split that matters in practice is "shrink": '\'N' and 'xNM' reach
 * short targets from almost any long base word, so they dominate the result
 * while explaining nothing.
 */
static const char *rule_class(const char *r)
{
    switch (r[0]) {
    case 'l': case 'u': case 'c': case 'C': case 't': case 'T':
    case 'E': case 'e':
	return "case";
    case '^': case '$': case 'i':
    case 'd': case 'p': case 'f': case 'z': case 'Z': case 'q':
    case 'y': case 'Y':
	return "affix";
    case 's':
	return "leet";
    case '\'': case 'x': case 'O': case 'D': case '[': case ']': case '@':
	return "shrink";
    case 'r': case '{': case '}': case 'k': case 'K': case '*':
	return "order";
    default:
	return "other";
    }
}

/* Is cls named in a comma-separated -C list? */
static int class_selected(const char *spec, const char *cls)
{
    const char *p = spec;
    size_t n = strlen(cls);

    while (*p) {
	const char *e = strchr(p, ',');
	size_t len = e ? (size_t)(e - p) : strlen(p);
	if (len == n && strncmp(p, cls, n) == 0) return 1;
	if (!e) break;
	p = e + 1;
    }
    return 0;
}

/*
 * dump_catalog - -Z: print the discovery rule catalog, then exit
 *
 * Standalone by design: it needs neither -G nor a wordlist, because the
 * question it answers -- is this rule in the catalog at all -- has nothing to
 * do with the inputs.  Honours -u, since the byte and UTF-32 compilers accept
 * different sets and validating with the wrong one is exactly the confusion
 * this option exists to remove, and -C so a class can be listed on its own.
 */
static void dump_catalog(void)
{
    char *workline = malloc(MAXLINE + 16);
    char *outline  = malloc(MAXLINE + 16);
    struct rule_workspace *rule_ws = malloc(sizeof(struct rule_workspace));
    int i, shown = 0, shown_valid = 0;

    if (!workline || !outline || !rule_ws) {
	fprintf(stderr, "Out of memory for catalog dump\n");
	exit(1);
    }
    build_rule_catalog();
    PackedCatalog = malloc(CatalogCount * sizeof(char *));
    CatalogValid = calloc(CatalogCount, sizeof(int));
    if (!PackedCatalog || !CatalogValid) {
	fprintf(stderr, "Out of memory for catalog dump\n");
	exit(1);
    }
    for (i = 0; i < CatalogCount; i++) {
	PackedCatalog[i] = malloc(MAXRULELINE + 16);
	if (!PackedCatalog[i]) {
	    fprintf(stderr, "Out of memory for catalog dump\n");
	    exit(1);
	}
	strncpy(PackedCatalog[i], CatalogRules[i], MAXRULELINE - 1);
	PackedCatalog[i][MAXRULELINE - 1] = 0;
	/* -Z reports what discovery will accept: usable by AT LEAST ONE engine,
	 * which is the same predicate run_discovery keeps a rule on.  Which
	 * engine is a per-word question and so is not a property of the rule. */
	{
	    int byte_ok = 0, u32_ok = 0;
	    Ruleecho = CatalogRules[i];
	    if (packrules(PackedCatalog[i]) == 0) {
		strncpy(workline, "Password", 9);
		if (applyrule(workline, outline, 8, PackedCatalog[i], rule_ws) != -3)
		    byte_ok = 1;
	    }
	    Ruleecho = NULL;
	    if (Utf32Rules) u32_ok = (validrule_u32(CatalogRules[i]) == 0);
	    if (!byte_ok && !u32_ok) continue;
	}
	CatalogValid[i] = 1;
    }
    for (i = 0; i < CatalogCount; i++) {
	const char *cls = rule_class(CatalogRules[i]);
	if (RuleClassSpec) {
	    int noshrink = (strcmp(RuleClassSpec, "no-shrink") == 0);
	    if (noshrink ? (strcmp(cls, "shrink") == 0)
			 : !class_selected(RuleClassSpec, cls)) continue;
	}
	printf("%s\t%s\t%s\n", CatalogValid[i] ? "valid" : "invalid", cls,
	       CatalogRules[i]);
	shown++;
	if (CatalogValid[i]) shown_valid++;
    }
    fflush(stdout);
    fprintf(stderr, "%d rules listed, %d valid%s\n", shown, shown_valid,
	    RuleClassSpec ? " (after -C)" : "");
    exit(0);
}

/*
 * audit_line - write one -l audit record: word:rule:result
 *
 * Discovery had no audit trail at all: Linefile was never referenced in
 * run_discovery, so -G runs produced an empty file however they were driven.
 * Without it a discovered rule cannot be checked, and truncate/extract rules
 * ('N, xNM) reach short targets from almost any long base word -- an
 * honest-looking positive that no amount of hit counting distinguishes from
 * a real generator.
 *
 * Format matches the normal-mode writer: the word is $HEX[] encoded when it
 * holds a colon or a control character, so the three fields stay parseable.
 * One fwrite per record; stdio serialises it across the worker threads.
 */
static void audit_line(FILE *f, char *buf, const char *key, int64_t wlen,
		       const char *rule, const char *result, int64_t rlen)
{
    char *d = buf;
    const char *s;
    int64_t x;
    int delflag = 0;

    for (x = 0, s = key; NoHEX == 0 && x < wlen; x++, s++) {
	if ((signed char)(*s) < '!' || *s == ':') { delflag = 1; break; }
    }
    if (delflag) {
	memcpy(d, "$HEX[", 5); d += 5;
	for (x = 0, s = key; x < wlen; x++, s++, d += 2)
	    *(unsigned short *)d = *(unsigned short *)&hexlut[((unsigned char)*s)*2];
	*d++ = ']';
    } else {
	memcpy(d, key, wlen); d += wlen;
    }
    *d++ = ':';
    for (x = 0, s = rule; *s && x < MAXRULELINE; s++, x++) {
	if (*s == '\r' || *s == '\n') break;
	*d++ = *s;
    }
    *d++ = ':';
    memcpy(d, result, rlen); d += rlen;
    *d++ = '\n';
    fwrite(buf, d - buf, 1, f);
}

MDXALIGN void phase1_worker(void *arg) {
    struct Phase1Arg *pa = (struct Phase1Arg *)arg;
    char *outline, *workline, *workline2;
    char *key, *eol, *s, *d, *ruleword;
    char *auditbuf = NULL;
    int64_t llen, wlen, tlen;
    uint64_t index;
    int r, delflag, x;
    Word_t *PV;

    outline = malloc(MAXLINE+16);
    workline = malloc(MAXLINE+16);
    workline2 = malloc(MAXLINE+16);
    struct rule_workspace *rule_ws = malloc(sizeof(struct rule_workspace));
    pa->hits = calloc(CatalogCount, sizeof(uint64_t));
    pa->total_hits = 0;
    pa->hi = calloc(CatalogCount, 1);
    if (Linefile) auditbuf = malloc(MAXLINE * 4 + MAXRULELINE + 64);

    if (!outline || !workline || !workline2 || !pa->hits || !rule_ws) {
	fprintf(stderr, "Out of memory in phase1_worker\n");
	return;
    }

    for (r = 0; r < CatalogCount; r++) {
	if (Interrupted) break;
	if (!CatalogValid[r]) continue;

	if (ShowProgress && pa->id == 0 && (r % 100) == 0) {
	    fprintf(stderr, "\r  %s/", commify(r));
	    fprintf(stderr, "%s rules tested...", commify(CatalogCount));
	}

	for (index = pa->start; index < pa->end; index++) {
	     /* -u: discovery asks whether ANY locale variant hits the target.
	      * The rule text is constant across this word loop, so the packed
	      * form is compiled once and cached, not once per word. */
	     {
	      int u32var, u32nvar = 1, u32inlen;
	      unsigned wenc; int use_u32 = 0;
	      for (u32var = 0;
		   u32var < (Utf32Rules ? u32nvar : 1);
		   u32var++) {
	    delflag = (((uint64_t)Sortlist[index]) & 0x8000000000000000L) ? 1 : 0;
	    if (delflag) continue;
	    key = (char *)((uint64_t)Sortlist[index] & 0x7fffffffffffffffL);
	    eol = findeol(key, Fileend - key);
	    if (!eol) eol = Fileend;
	    if (eol > key && eol[-1] == '\r') eol--;
	    wlen = llen = eol - key;
	    if (wlen > 5 && strncmp(key, "$HEX[", 5) == 0) {
		wlen = llen = get32(key+5, (unsigned char *)workline, wlen-6);
		key = workline;
		key[wlen] = 0;
	    }
	    u32inlen = llen;
	    /* Engine choice is per WORD here, not per run.  Discovery used to read
	     * the global, so under -8 a word that is not valid UTF-8 was handed to
	     * utf8_to_utf32, refused, and reported as ZERO RULES FOUND -- which is
	     * indistinguishable from no rule existing, and contradicted the
	     * generation path in the same binary, which runs such a word on the byte
	     * engine quite happily.  Measured: base $HEX[6b6f7270ff73] with target
	     * base+"1" found $1 and i61 in byte mode and NOTHING under -8.
	     *
	     * No rule TAG is consulted, unlike the -r path: the built-in catalog has
	     * no UTF-32-REQUIRED entries.  Both compilers accept the same 17,318 of
	     * 17,320 and reject the same two, @? and e?, so there is nothing for a
	     * tag to say.  Re-check that if the catalog gains quoted operands. */
	    { int _h = el_head_of(key, wlen);
	      llen = _h;
	      wenc = classify_utf8(key, (size_t)_h);
	      use_u32 = Utf32Rules
		      ? pick_engine(wenc, CatalogU32[r], CatalogByte[r]) : 0;
	      if (use_u32 < 0) continue; /* neither engine; catalog has none today */
	      tlen = use_u32
		  ? applyrule_u32(CatalogRules[r],key,llen,outline,MAXLINE-(wlen-_h),u32var,&u32nvar)
		  : applyrule(key, outline, llen, PackedCatalog[r], rule_ws);
	      tlen = el_join(key, wlen, _h, outline, tlen);
	    }
	    if (tlen <= 0) continue;
	    if ((wlen == tlen) && strncmp(key, outline, wlen) == 0)
		continue;

	    /* HEX encode if needed */
	    ruleword = outline;
	    delflag = 0;
	    for (x = 0, s = outline; NoHEX == 0 && x < tlen; s++, x++) {
		if ((signed char)(*s) < '!' || *s == ':') { delflag = 1; break; }
	    }
	    if (delflag) {
		/* HEX output is 5 + tlen*2 + 2 bytes; skip if it won't fit */
		if (tlen * 2 + 7 > MAXLINE + 16) continue;
		memcpy(workline2, "$HEX[", 5);
		d = workline2 + 5;
		for (x = 0, s = outline; x < tlen; x++, s++, d += 2)
		    *(unsigned short *)d = *(unsigned short *)&hexlut[((unsigned char)*s)*2];
		*d++ = ']'; *d = 0;
		tlen = d - workline2;
		ruleword = workline2;
	    }

	    JSLG(PV, Match, (uint8_t *)ruleword);
	    if (PV) {
		pa->hits[r]++;
		pa->total_hits++;
		/* Did -u matter here?  The precise question is whether the byte
		 * engine could have produced this match; the cheap proxy that
		 * answers it in practice is whether the base word was non-ASCII
		 * at all.  Scanned only on a match, so the hot loop is unchanged. */
		if (pa->hi && !pa->hi[r]) {
		    int64_t hb;
		    for (hb = 0; hb < wlen; hb++)
			if ((unsigned char)key[hb] >= 0x80) { pa->hi[r] = 1; break; }
		}
		if (Linefile && auditbuf)
		    audit_line(Linefile, auditbuf, key, wlen,
			       CatalogRules[r], ruleword, tlen);
	    }
	      }
	     }
	}
    }

    free(outline); free(workline); free(workline2);
    if (auditbuf) free(auditbuf);
}


/*
 * enc_word - a word in the form Match keys use: as-is, or $HEX[] when it
 * holds a byte below '!' (which includes every byte >= 0x80) or a ':'.
 */
static char *enc_word(const unsigned char *w, int n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    int i, plain = 1;
    char *d = out;

    for (i = 0; i < n; i++)
	if ((signed char)w[i] < '!' || w[i] == ':') { plain = 0; break; }
    if (plain) {
	memcpy(out, w, n);
	out[n] = 0;
	return out;
    }
    memcpy(d, "$HEX[", 5);
    d += 5;
    for (i = 0; i < n; i++) {
	*d++ = hx[w[i] >> 4];
	*d++ = hx[w[i] & 15];
    }
    *d++ = ']';
    *d = 0;
    return out;
}

/*
 * affix_steps - how many steps an affix string costs against -D.  Each
 * character is one, except that a year, 1900 to 2099, counts as one: a year
 * is the commonest suffix there is, and as four appends it would need -D 4,
 * which turns the random search into noise.  Greedy from the left, so 11992
 * is 1 + 1992 and 19921 is 1992 + 1.
 */
static int affix_steps(const unsigned char *a, int n)
{
    int i = 0, steps = 0;

    while (i < n) {
	if (n - i >= 4 &&
	    ((a[i] == '1' && a[i+1] == '9') || (a[i] == '2' && a[i+1] == '0')) &&
	    a[i+2] >= '0' && a[i+2] <= '9' && a[i+3] >= '0' && a[i+3] <= '9')
	    i += 4;
	else
	    i++;
	steps++;
    }
    return steps;
}

/*
 * derive_affix_chains - every chain of appends and prepends of 2..MaxDepth
 * steps (affix_steps: a year is one step),
 * found exactly instead of searched for.
 *
 * Such a chain only ever writes prefix + word + suffix, so a target t is
 * reached from base word w exactly when t = p . w . s with |p| + |s| = k.
 * For each target and each split, look the middle up among the base words.
 * That is MaxDepth^2/2 lookups per target, it finds $1 $0 $6 for monkey106
 * whether or not $1 or $1 $0 alone hits anything, and its counts are exact.
 * Random search reached a three-append answer with probability ~1/|catalog|^3.
 * Commands: prepends first, last character first, then appends in order, so
 * ^0 $6 rather than $6 ^0.  Only affixes the catalog and -C allow are used.
 * A lone year is a chain of four commands, which Phase 1 cannot produce, so
 * it is derived here too; only a single character is left to Phase 1.
 */
static void derive_affix_chains(void)
{
    unsigned char ok[2][256];	/* [0] append $c usable, [1] prepend ^c */
    Pvoid_t Base = NULL, Derived = NULL;
    Word_t *PV, *BV;
    uint64_t index, nrules = 0, nhits = 0;
    char *key, *eol, *enc, *rule, *d, *keybuf, *auditbuf = NULL;
    unsigned char *raw, *wraw;
    int64_t wlen;
    int k, p, sfx, i, tl, rc;

    if (EmailLocal) {
	fprintf(stderr, "Phase 2a: affix chains are searched, not derived, under email-local mode\n");
	return;
    }
    memset(ok, 0, sizeof ok);
    for (i = 0; i < CatalogPickCount; i++) {
	const char *cr = CatalogRules[CatalogPick[i]];
	if (cr[1] && !cr[2]) {
	    if (cr[0] == '$') ok[0][(unsigned char)cr[1]] = 1;
	    if (cr[0] == '^') ok[1][(unsigned char)cr[1]] = 1;
	}
    }
    enc = malloc(2 * MAXLINE + 16);
    rule = malloc(4 * MAXLINE + 16);
    keybuf = malloc(MAXLINE + 16);
    raw = malloc(MAXLINE + 16);
    wraw = malloc(MAXLINE + 16);
    if (!enc || !rule || !keybuf || !raw || !wraw) {
	fprintf(stderr, "Out of memory deriving affix chains\n");
	exit(1);
    }

    /* The base words, keyed as Match keys are, valued index+1 */
    for (index = 0; index < Line_global; index++) {
	if (((uint64_t)Sortlist[index]) & 0x8000000000000000L) continue;
	key = (char *)((uint64_t)Sortlist[index] & 0x7fffffffffffffffL);
	eol = findeol(key, Fileend - key);
	if (!eol) eol = Fileend;
	if (eol > key && eol[-1] == '\r') eol--;
	wlen = eol - key;
	if (wlen > MAXLINE) continue;
	if (wlen > 5 && strncmp(key, "$HEX[", 5) == 0) {
	    wlen = get32(key + 5, wraw, (int)(wlen - 6));
	} else
	    memcpy(wraw, key, wlen);
	enc_word(wraw, (int)wlen, enc);
	JSLI(BV, Base, (uint8_t *)enc);
	if (!BV) { fprintf(stderr, "Out of memory deriving affix chains\n"); exit(1); }
	*BV = index + 1;
    }

    /* Every target, every split that strips 2..MaxDepth characters */
    keybuf[0] = 0;
    JSLF(PV, Match, (uint8_t *)keybuf);
    while (PV) {
	tl = (int)strlen(keybuf);
	if (tl > 6 && strncmp(keybuf, "$HEX[", 5) == 0 && keybuf[tl - 1] == ']')
	    tl = get32(keybuf + 5, raw, tl - 6);
	else
	    memcpy(raw, keybuf, tl);
	for (k = 2; k <= 4 * MaxDepth && k < tl; k++) {
	    for (p = 0; p <= k; p++) {
		sfx = k - p;
		if (affix_steps(raw, p) + affix_steps(raw + tl - sfx, sfx) > MaxDepth)
		    continue;
		for (i = 0; i < p; i++) if (!ok[1][raw[i]]) break;
		if (i < p) continue;
		for (i = tl - sfx; i < tl; i++) if (!ok[0][raw[i]]) break;
		if (i < tl) continue;
		enc_word(raw + p, tl - k, enc);
		JSLG(BV, Base, (uint8_t *)enc);
		if (!BV) continue;
		d = rule;
		for (i = p - 1; i >= 0; i--) {
		    if (d > rule) *d++ = ' ';
		    *d++ = '^'; *d++ = raw[i];
		}
		for (i = tl - sfx; i < tl; i++) {
		    if (d > rule) *d++ = ' ';
		    *d++ = '$'; *d++ = raw[i];
		}
		*d = 0;
		JSLI(PV, Derived, (uint8_t *)rule);
		if (!PV) { fprintf(stderr, "Out of memory deriving affix chains\n"); exit(1); }
		if (*PV == 0) nrules++;
		(*PV)++;
		nhits++;
		if (Linefile) {
		    uint64_t bi = *BV - 1;
		    char *bk = (char *)((uint64_t)Sortlist[bi] & 0x7fffffffffffffffL);
		    char *be = findeol(bk, Fileend - bk);
		    if (!be) be = Fileend;
		    if (be > bk && be[-1] == '\r') be--;
		    if (!auditbuf) auditbuf = malloc(MAXLINE * 4 + MAXRULELINE + 64);
		    if (auditbuf)
			audit_line(Linefile, auditbuf, bk, be - bk, rule, keybuf,
				   (int64_t)strlen(keybuf));
		}
	    }
	}
	JSLG(PV, Match, (uint8_t *)keybuf);	/* re-seat after JSLI on Derived */
	JSLN(PV, Match, (uint8_t *)keybuf);
    }

    /* Into MRule, as Phase 2 results are merged */
    rule[0] = 0;
    JSLF(PV, Derived, (uint8_t *)rule);
    while (PV) {
	Word_t hits = *PV;
	Word_t *MV;
	if ((int)hits >= MinHits) {
	    JSLI(MV, MRule, (uint8_t *)rule);
	    if (MV) {
		if (*MV == 0) Rulehits++;
		*MV += hits;
		Matchhits += hits;
	    }
	}
	JSLN(PV, Derived, (uint8_t *)rule);
    }
    JSLFA(rc, Base);
    JSLFA(rc, Derived);
    (void)rc;
    free(enc); free(rule); free(keybuf); free(raw); free(wraw);
    if (auditbuf) free(auditbuf);
    AffixDerived = 1;
    /* Two calls: commify() returns one shared buffer. */
    fprintf(stderr, "Phase 2a: %s append/prepend chains derived exactly,",
	    commify(nrules));
    fprintf(stderr, " %s matches\n", commify(nhits));
}


/*
 * chain_is_padding - does dropping one command give the same candidate?
 *
 * A chain that reaches a target only because one of its commands changes
 * nothing on that word (truncate past the end, swap a position with itself,
 * substitute a character the word lacks) is the shorter chain with a no-op
 * attached, and reporting it buries the chains that say something.  Asked
 * only on a hit, so the extra applies cost little.
 */
static int chain_is_padding(const char *chain, const int *off, const int *len,
	int depth, const char *key, int wlen, int h, int use_u32, int u32var,
	const char *want, int64_t wantlen, char *subbuf, char *subpacked,
	char *subout, struct rule_workspace *rule_ws)
{
    int j, k, nv;
    int64_t t;
    char *d;

    for (j = 0; j < depth; j++) {
	d = subbuf;
	for (k = 0; k < depth; k++) {
	    if (k == j) continue;
	    if (d > subbuf) *d++ = ' ';
	    memcpy(d, chain + off[k], len[k]);
	    d += len[k];
	}
	*d = 0;
	if (use_u32) {
	    nv = 1;
	    t = applyrule_u32(subbuf, key, h, subout, MAXLINE - (wlen - h), u32var, &nv);
	} else {
	    strcpy(subpacked, subbuf);
	    if (packrules(subpacked) != 0) continue;
	    t = applyrule((char *)key, subout, h, subpacked, rule_ws);
	}
	t = el_join(key, wlen, h, subout, (int)t);
	if (t == wantlen && memcmp(subout, want, (size_t)t) == 0) return 1;
    }
    return 0;
}


/*
 * discover_worker - Phase 2 thread function
 *
 * Each thread independently generates random chains of 2-MaxDepth rules,
 * tests them against all base words, and records matches.
 */
MDXALIGN void discover_worker(void *arg) {
    struct DiscoverArg *da = (struct DiscoverArg *)arg;
    struct rule_workspace *rule_ws = malloc(sizeof(struct rule_workspace));
    uint32_t seed = da->seed;
    int64_t iters = da->iters;
    int id = da->id;
    char *chainbuf, *packedbuf, *outline, *workline, *workline2;
    int chain_byte, chain_u32;	/* which engine compiled the current chain */
    char *auditbuf = NULL;
    char *key, *eol, *s, *d, *ruleword, *rule;
    int64_t llen, wlen, tlen;
    uint64_t index, chain_hits;
    int depth, r, delflag, x, whead = 0;
    Word_t *PV;
    int64_t i;
    int do_sample;
    uint32_t sample_thresh, seed2;
    int ralloc;
    int64_t npairs = da->pair_end - da->pair_start;
    int pairmode, pass, npass, sampling, lastpass;
    int compoff[16], complen[16];
    char *subbuf, *subpacked, *subout;

    /* Precompute sampling threshold from percentage */
    do_sample = (SampleRate < 100.0);
    if (do_sample)
	sample_thresh = (uint32_t)(SampleRate / 100.0 * 4294967296.0);
    else
	sample_thresh = 0xFFFFFFFFU;

    /* Thread-local results array */
    ralloc = 4096;
    da->results = malloc(ralloc * sizeof(struct ChainResult));
    da->nresults = 0;
    da->alloc_results = ralloc;

    chainbuf = malloc(MAXRULELINE+16);
    packedbuf = malloc(MAXRULELINE+16);
    outline = malloc(MAXLINE+16);
    workline = malloc(MAXLINE+16);
    workline2 = malloc(MAXLINE+16);
    subbuf = malloc(MAXRULELINE+16);
    subpacked = malloc(MAXRULELINE+16);
    subout = malloc(MAXLINE+16);
    if (!chainbuf || !packedbuf || !outline || !workline || !workline2 ||
	!subbuf || !subpacked || !subout || !da->results) {
	fprintf(stderr,"Out of memory in discover_worker\n");
	return;
    }

    for (i = 0; i < npairs + iters; i++) {
	if (Interrupted) break;
	pairmode = (i < npairs);
	if (ShowProgress && id == 0 && (i % 1000) == 0 && i > 0)
	    fprintf(stderr,"\r  Phase 2: %s iterations...",
		commify((uint64_t)i * (uint64_t)Maxt));

	/* Phase 2a: the next ordered pair of PairList, exhaustively.
	 * Otherwise a random chain of depth 2..MaxDepth. */
	depth = 2;
	if (!pairmode && MaxDepth > 2)
	    depth = 2 + (int)(xorshift32(&seed) % (unsigned)(MaxDepth - 1));

	d = chainbuf;
	delflag = 0;
	for (r = 0; r < depth; r++) {
	    int rlen;
	    if (r > 0) *d++ = ' ';
	    if (pairmode) {
		int64_t p = da->pair_start + i;
		rule = PairList[r == 0 ? p / PairCount : p % PairCount];
	    } else if (HotRuleCount > 0 && (xorshift32(&seed) % 100) < 60)
		rule = HotRuleList[xorshift32(&seed) % (unsigned)HotRuleCount];
	    else
		/* Only rules the catalog validation and -C kept: drawing from
		 * the whole catalog put @? and e?, which no compiler accepts,
		 * and every -C-excluded rule into chains. */
		rule = CatalogRules[CatalogPick[xorshift32(&seed) % (unsigned)CatalogPickCount]];
	    rlen = strlen(rule);
	    if (d - chainbuf + rlen + 2 > MAXRULELINE) { delflag = 1; break; }
	    compoff[r] = (int)(d - chainbuf);
	    complen[r] = rlen;
	    memcpy(d, rule, rlen);
	    d += rlen;
	}
	*d = 0;
	if (delflag) continue;

	/* All appends and prepends: derive_affix_chains found these exactly,
	 * so testing one again would count its hits twice. */
	if (AffixDerived) {
	    for (r = 0; r < depth; r++)
		if (complen[r] != 2 || (chainbuf[compoff[r]] != '$' &&
					chainbuf[compoff[r]] != '^'))
		    break;
	    if (r == depth) continue;
	}

	/* Bloom dedup: skip a chain only when BOTH its bits are already set.
	 * Skipping on either bit made a filter a seventh full reject about a
	 * quarter of chains never tested, for the rest of the run.  The pairs
	 * are distinct by construction, so Phase 2a only records them. */
	{
	    uint64_t bh1 = XXH3_64bits(chainbuf, strlen(chainbuf));
	    uint64_t bh2 = bh1 >> 17 ^ bh1;
	    uint64_t dup1 = Bloomset(bh1 & BLOOMMASK);
	    uint64_t dup2 = Bloomset(bh2 & BLOOMMASK);
	    if (!pairmode && dup1 && dup2) continue;
	}

	/* Pack and validate */
	strncpy(packedbuf, chainbuf, MAXRULELINE-1);
	packedbuf[MAXRULELINE-1] = 0;
	/* Per-pair validity, as at the catalog validation above.  packedbuf must
	 * be COMPILED even under -8, because a word that is not valid UTF-8 runs
	 * this chain on the byte engine.  Requiring BOTH compilers instead would
	 * be safe but lossy: measured 1,255 of 1,081,921 chains (0.12%) are
	 * byte-only, and discarding them made -8 find FEWER rules than byte mode
	 * for exactly the words that can only use the byte engine. */
	chain_byte = 0;
	Ruleecho = chainbuf;
	if (packrules(packedbuf) == 0) {
	    strncpy(workline, "Password", 9);
	    if (applyrule(workline, outline, 8, packedbuf, rule_ws) != -3)
		chain_byte = 1;
	}
	Ruleecho = NULL;
	chain_u32 = Utf32Rules ? (validrule_u32(chainbuf) == 0) : 0;
	if (!chain_byte && !chain_u32) {
	    __sync_add_and_fetch(&ChainCompileFail, 1);
	    continue;
	}

	/* Test chain against base words, count hits.  Under sampling, a chain
	 * that hits any sampled word is counted again over EVERY word, so -H
	 * and the reported count are exact: -H used to compare the SAMPLED
	 * count, and at a 7% sample -H 5 meant about 70 real hits. */
	npass = do_sample ? 2 : 1;
	for (pass = 0; pass < npass; pass++) {
	sampling = (pass == 0 && do_sample);
	lastpass = (pass == npass - 1);
	chain_hits = 0;
	seed2 = seed;
	for (index = 0; index < Line_global; index++) {
	     /* -u: a rule can have more than one right answer when a case
	      * mapping is locale-ambiguous, so discovery asks whether ANY
	      * variant hits the target. The bound is re-read each pass because
	      * the count is not known until the first apply reports it. */
	     {
	      int u32var, u32nvar = 1, u32inlen;
	      unsigned wenc; int use_u32 = 0;
	      for (u32var = 0;
		   u32var < (Utf32Rules ? u32nvar : 1);
		   u32var++) {
	    if (sampling && xorshift32(&seed2) > sample_thresh) continue;
	    delflag = (((uint64_t)Sortlist[index]) & 0x8000000000000000L) ? 1 : 0;
	    if (delflag) continue;
	    key = (char *)((uint64_t)Sortlist[index] & 0x7fffffffffffffffL);
	    eol = findeol(key, Fileend - key);
	    if (!eol) eol = Fileend;
	    if (eol > key && eol[-1] == '\r') eol--;
	    wlen = llen = eol - key;
	    if (wlen > 5 && strncmp(key, "$HEX[", 5) == 0) {
		wlen = llen = get32(key+5, (unsigned char *)workline, wlen-6);
		key = workline;
		key[wlen] = 0;
	    }
	    u32inlen = llen;
	    /* Per-WORD engine choice; see the phase-1 site for why. */
	    { int _h = el_head_of(key, wlen);
	      whead = _h;
	      llen = _h;
	      wenc = classify_utf8(key, (size_t)_h);
	      use_u32 = Utf32Rules ? pick_engine(wenc, chain_u32, chain_byte) : 0;
	      if (use_u32 < 0) continue;
	      tlen = use_u32
		  ? applyrule_u32(chainbuf,key,llen,outline,MAXLINE-(wlen-_h),u32var,&u32nvar)
		  : applyrule(key, outline, llen, packedbuf, rule_ws);
	      tlen = el_join(key, wlen, _h, outline, tlen);
	    }
	    if (tlen <= 0) continue;
	    if ((wlen == tlen) && strncmp(key, outline, wlen) == 0) continue;

	    ruleword = outline;
	    delflag = 0;
	    for (x = 0, s = outline; NoHEX == 0 && x < tlen; s++, x++) {
		if ((signed char)(*s) < '!' || *s == ':') { delflag = 1; break; }
	    }
	    if (delflag) {
		/* HEX output is 5 + tlen*2 + 2 bytes; skip if it won't fit */
		if (tlen * 2 + 7 > MAXLINE + 16) continue;
		memcpy(workline2, "$HEX[", 5);
		d = workline2 + 5;
		for (x = 0, s = outline; x < tlen; x++, s++, d += 2)
		    *(unsigned short *)d = *(unsigned short *)&hexlut[((unsigned char)*s)*2];
		*d++ = ']'; *d = 0;
		ruleword = workline2;
	    }

	    JSLG(PV, Match, (uint8_t *)ruleword);
	    if (PV && chain_is_padding(chainbuf, compoff, complen, depth, key,
			(int)wlen, whead, use_u32, u32var, outline, tlen,
			subbuf, subpacked, subout, rule_ws))
		PV = NULL;
	    if (PV) {
		chain_hits++;
		/* tlen is not updated by the HEX branch here (unlike phase 1), so
		 * the encoded form is measured directly. */
		if (Linefile && lastpass) {
		    if (!auditbuf)
			auditbuf = malloc(MAXLINE * 4 + MAXRULELINE + 64);
		    if (auditbuf)
			audit_line(Linefile, auditbuf, key, wlen, chainbuf, ruleword,
				   delflag ? (int64_t)strlen(ruleword) : tlen);
		}
	    }
	      }
	     }
	}
	if (sampling && chain_hits == 0) break;
	}

	/* Record chain if it meets minimum hit threshold */
	if (chain_hits > 0 && (int)chain_hits >= MinHits) {
	    if (da->nresults >= da->alloc_results) {
		da->alloc_results *= 2;
		da->results = realloc(da->results,
		    da->alloc_results * sizeof(struct ChainResult));
		if (!da->results) {
		    fprintf(stderr, "Out of memory in discover_worker results\n");
		    break;
		}
	    }
	    da->results[da->nresults].chain = strdup(chainbuf);
	    da->results[da->nresults].hits = chain_hits;
	    da->nresults++;
	    __sync_add_and_fetch(&Matchhits, chain_hits);
	    __sync_add_and_fetch(&Rulehits, 1);
	}
    }

    free(chainbuf); free(packedbuf); free(outline);
    free(workline); free(workline2);
    free(subbuf); free(subpacked); free(subout);
}


/*
 * run_discovery - orchestrate Phase 1 (exhaustive) and Phase 2 (random chains)
 */
static void run_discovery(uint64_t Line, char *ruleline, char *ruleline1,
			  char *workline, char *outline) {
    struct rule_workspace _rule_ws, *rule_ws = &_rule_ws;
    int i, x;
    uint64_t work, curpos;
    struct JOB *job;
    Word_t *PV;
    struct timespec starttime, curtime;
    double wtime;
    uint64_t p1_rulehits, p1_matchhits;

    /* Wind down cleanly on interrupt so partial results are still written. */
    signal(SIGINT, discovery_signal);
    signal(SIGTERM, discovery_signal);

    build_rule_catalog();
    fprintf(stderr, "Rule catalog: %s single rules\n", commify(CatalogCount));

    /* Pre-pack and validate all catalog rules (main thread, once) */
    PackedCatalog = malloc(CatalogCount * sizeof(char *));
    CatalogValid = calloc(CatalogCount, sizeof(int));
    CatalogByte = calloc(CatalogCount, 1);
    CatalogU32 = calloc(CatalogCount, 1);
    if (!PackedCatalog || !CatalogValid || !CatalogByte || !CatalogU32) {
	fprintf(stderr, "Out of memory for packed catalog\n");
	exit(1);
    }
    {
	int valid = 0;
	for (i = 0; i < CatalogCount; i++) {
	    PackedCatalog[i] = malloc(MAXRULELINE+16);
	    if (!PackedCatalog[i]) {
		fprintf(stderr, "Out of memory packing rule %d\n", i);
		exit(1);
	    }
	    strncpy(PackedCatalog[i], CatalogRules[i], MAXRULELINE-1);
	    PackedCatalog[i][MAXRULELINE-1] = 0;
	    /* Engine dispatch is per WORD, so EITHER engine may be handed any
	     * catalog rule, and a rule is only usable if BOTH can run it.
	     *
	     * The previous form validated with one compiler and skipped the
	     * other's preparation entirely.  Under -8 that meant packrules()
	     * never ran, so PackedCatalog[] held RAW UNCOMPILED RULE TEXT, and
	     * a word that is not valid UTF-8 -- which takes the byte engine --
	     * executed it.  $HEX[6b6f7270ff73] found $1 and NOT i61: rules whose
	     * packed form happens to equal their source text worked, the rest
	     * silently did not.  Corrupt input, not zero output, which is worse.
	     *
	     * Requiring both costs nothing measurable: of the 17,320 catalog
	     * rules both compilers accept the same 17,318 and both refuse @? and
	     * e?.  If that ever diverges the count below moves and says so --
	     * the alternative, dispatching on rule class, is what the byte
	     * engine cannot support for a word it cannot decode. */
	    /* Quiet: the refusals are counted in "valid rules after packing". */
	    Rulequiet = 1;
	    Ruleecho = CatalogRules[i];
	    if (packrules(PackedCatalog[i]) == 0) {
		strncpy(workline, "Password", 9);
		if (applyrule(workline, outline, 8, PackedCatalog[i], rule_ws) != -3)
		    CatalogByte[i] = 1;
	    }
	    Ruleecho = NULL;
	    Rulequiet = 0;
	    if (Utf32Rules)
		CatalogU32[i] = (validrule_u32(CatalogRules[i]) == 0);
	    /* Either engine is enough to keep the rule; the apply site skips the
	     * pairs whose own engine cannot run it. */
	    if (!CatalogByte[i] && !CatalogU32[i]) continue;
	    CatalogValid[i] = 1;
	    valid++;
	}
	fprintf(stderr, "  %d valid rules after packing\n", valid);
    }

    /* -C: restrict the catalog by rule class before any work is done. */
    if (RuleClassSpec) {
	int kept = 0, dropped = 0;
	int noshrink = (strcmp(RuleClassSpec, "no-shrink") == 0);

	for (i = 0; i < CatalogCount; i++) {
	    const char *cls;
	    if (!CatalogValid[i]) continue;
	    cls = rule_class(CatalogRules[i]);
	    if (noshrink ? (strcmp(cls, "shrink") == 0)
			 : !class_selected(RuleClassSpec, cls)) {
		CatalogValid[i] = 0;
		dropped++;
	    } else kept++;
	}
	fprintf(stderr, "  -C %s: kept %d rules, dropped %d\n",
		RuleClassSpec, kept, dropped);
	if (kept == 0) {
	    fprintf(stderr, "  No rules remain after -C; nothing to discover.\n");
	    exit(1);
	}
    }

    /* Phase 2 draws catalog rules from this list, so it sees exactly the
     * rules Phase 1 tested: valid, and kept by -C. */
    CatalogPick = malloc((CatalogCount + 1) * sizeof(int));
    if (!CatalogPick) {
	fprintf(stderr, "Out of memory for catalog index\n");
	exit(1);
    }
    CatalogPickCount = 0;
    for (i = 0; i < CatalogCount; i++)
	if (CatalogValid[i]) CatalogPick[CatalogPickCount++] = i;

    /* Terminate procjob workers before Phase 1 (they served line counting) */
    if (Workthread) {
	possess(FreeWaiting);
	wait_for(FreeWaiting, NOT_TO_BE, 0);
	job = FreeHead;
	FreeHead = job->next;
	if (FreeHead == NULL) FreeTail = &FreeHead;
	twist(FreeWaiting, BY, -1);
	job->next = NULL;
	job->func = JOB_DONE;
	possess(WorkWaiting);
	*WorkTail = job;
	WorkTail = &(job->next);
	twist(WorkWaiting, BY, +1);
	join_all();
	Workthread = 0;
    }

    /* Phase 1: Each worker owns a wordlist slice, iterates ALL rules */
    fprintf(stderr, "Phase 1: Testing all single rules against %s base words",
	    commify(Line));
    fprintf(stderr, " with %d threads...\n", Maxt);
    current_utc_time(&starttime);

    {
	struct Phase1Arg *p1args;
	uint64_t chunk;
	int r;

	p1args = calloc(Maxt, sizeof(struct Phase1Arg));
	if (!p1args) {
	    fprintf(stderr, "Out of memory for Phase 1 args\n");
	    exit(1);
	}
	chunk = Line / Maxt;
	for (i = 0; i < Maxt; i++) {
	    p1args[i].id = i;
	    p1args[i].start = (uint64_t)i * chunk;
	    p1args[i].end = (i == Maxt - 1) ? Line : (uint64_t)(i + 1) * chunk;
	    launch(phase1_worker, &p1args[i]);
	}
	join_all();

	/* Aggregate per-thread hit counts into MRule */
	for (i = 0; i < Maxt; i++) {
	    Matchhits += p1args[i].total_hits;
	    if (!p1args[i].hits) continue;
	    for (r = 0; r < CatalogCount; r++) {
		if (p1args[i].hits[r] > 0) {
		    JSLI(PV, MRule, (uint8_t *)CatalogRules[r]);
		    if (PV) *PV += p1args[i].hits[r];
		    if (p1args[i].hi && p1args[i].hi[r]) {
			JSLI(PV, MRuleHi, (uint8_t *)CatalogRules[r]);
			if (PV) *PV = 1;
		    }
		}
	    }
	    free(p1args[i].hits);
	    if (p1args[i].hi) free(p1args[i].hi);
	}
	/* Count unique rules with hits */
	ruleline[0] = 0;
	JSLF(PV, MRule, (uint8_t *)ruleline);
	while (PV) { Rulehits++; JSLN(PV, MRule, (uint8_t *)ruleline); }

	free(p1args);
    }

    current_utc_time(&curtime);
    wtime = (double)curtime.tv_sec + (double)(curtime.tv_nsec) / 1000000000.0;
    wtime -= (double)starttime.tv_sec + (double)(starttime.tv_nsec) / 1000000000.0;
    if (Interrupted)
	fprintf(stderr, "\nInterrupted: winding down, partial results will be written.\n");
    fprintf(stderr, "%sPhase 1 complete: %s rules matched", ShowProgress ? "\r" : "",
	    commify(Rulehits));
    fprintf(stderr, " %s times in %.4f seconds\n",
	    commify(Matchhits), wtime);

    /* Collect hot rules from MRule for Phase 2 seeding */
    HotRuleCount = 0;
    HotRuleList = calloc(Rulehits + 1, sizeof(char *));
    if (!HotRuleList) {
	fprintf(stderr, "Out of memory for hot rule list\n");
	exit(1);
    }

    {
	uint64_t *hothits = calloc(Rulehits + 1, sizeof(uint64_t));
	int *order, k, cap, isaffix;
	Pvoid_t Seen = NULL;
	Word_t *SV;
	int rc;

	if (!hothits) {
	    fprintf(stderr, "Out of memory for hot rule list\n");
	    exit(1);
	}
	ruleline[0] = 0;
	JSLF(PV, MRule, (uint8_t *)ruleline);
	while (PV) {
	    hothits[HotRuleCount] = *PV;
	    HotRuleList[HotRuleCount++] = strdup(ruleline);
	    JSLN(PV, MRule, (uint8_t *)ruleline);
	}
	fprintf(stderr, "Phase 1: %d hot rules (with hits) collected\n", HotRuleCount);

	/* Phase 2a pairs every rule of PairList with every rule of it, in both
	 * orders, so a two-command answer is found deterministically rather
	 * than by the luck of random draws.  First every usable single append
	 * and prepend, hot or not: the commonest habit (two digits) needs
	 * $X $Y whether or not $X alone is a target.  Then the hot rules, most
	 * hits first.  Capped at sqrt(-N) rules, so it costs at most -N chains. */
	PairList = malloc((CatalogPickCount + HotRuleCount + 1) * sizeof(char *));
	order = malloc((HotRuleCount + 1) * sizeof(int));
	if (!PairList || !order) {
	    fprintf(stderr, "Out of memory for pair list\n");
	    exit(1);
	}
	PairCount = 0;
	for (k = 0; k < CatalogPickCount; k++) {
	    char *cr = CatalogRules[CatalogPick[k]];
	    isaffix = (cr[0] == '$' || cr[0] == '^') && cr[1] && !cr[2];
	    if (!isaffix) continue;
	    JSLI(SV, Seen, (uint8_t *)cr);
	    if (*SV) continue;
	    *SV = 1;
	    PairList[PairCount++] = cr;
	}
	for (k = 0; k < HotRuleCount; k++) order[k] = k;
	for (k = 1; k < HotRuleCount; k++) {	/* insertion sort, hits desc */
	    int v = order[k], m = k - 1;
	    while (m >= 0 && hothits[order[m]] < hothits[v]) {
		order[m + 1] = order[m];
		m--;
	    }
	    order[m + 1] = v;
	}
	for (k = 0; k < HotRuleCount; k++) {
	    JSLI(SV, Seen, (uint8_t *)HotRuleList[order[k]]);
	    if (*SV) continue;
	    *SV = 1;
	    PairList[PairCount++] = HotRuleList[order[k]];
	}
	for (cap = 0; (int64_t)(cap + 1) * (cap + 1) <= (int64_t)MaxIter; cap++) ;
	if (PairCount > cap) PairCount = cap;
	JSLFA(rc, Seen);
	(void)rc;
	free(order);
	free(hothits);
    }

    p1_rulehits = Rulehits;
    p1_matchhits = Matchhits;

    /* Phase 2: Random chain generation */
    if (MaxDepth > 1 && MaxIter > 0) {
	struct DiscoverArg *args;
	int j;

	/* Allocate Bloom filter for Phase 2 chain dedup */
	if (!Bloom) {
	    Bloom = calloc(BLOOMSIZE/64 + 1, sizeof(uint64_t));
	    if (!Bloom) {
		fprintf(stderr, "Can't allocate Bloom filter for Phase 2\n");
		exit(1);
	    }
	}

	/* Auto-calculate sample rate if not specified (-S).
	 * Target: Phase 2 completes in ~90 seconds.
	 * cost_per_rule from Phase 1, empirical 40x multiplier for
	 * multi-rule chains with match-rate overhead.
	 */
	if (SampleRate < 0.0) {
	    double cost_per_rule = wtime / (double)CatalogCount;
	    double target_secs = 90.0;
	    if (cost_per_rule > 0.0) {
		SampleRate = target_secs * (double)Maxt * 100.0
			   / ((double)MaxIter * 40.0 * cost_per_rule);
		if (SampleRate > 100.0) SampleRate = 100.0;
		if (SampleRate < 0.001) SampleRate = 0.001;
	    } else {
		SampleRate = 100.0;
	    }
	    fprintf(stderr, "Auto sample rate: %.4f%% (targeting ~%.0fs Phase 2)\n",
		    SampleRate, target_secs);
	}

	current_utc_time(&starttime);

	args = malloc(2 * Maxt * sizeof(struct DiscoverArg));
	if (!args) {
	    fprintf(stderr, "Out of memory for Phase 2 args\n");
	    exit(1);
	}
	/* A random chain that does not compile is a wasted draw, not news:
	 * count it for the summary instead of printing the compiler's error,
	 * which from 16 threads interleaved into unreadable output. */
	Rulequiet = 1;
	ChainCompileFail = 0;

	derive_affix_chains();

	/* Phase 2a: every ordered pair of PairList, split across threads.  It
	 * finishes before the random phase starts, so no chain is tested by
	 * both. */
	{
	    int64_t npairs = (int64_t)PairCount * PairCount;
	    fprintf(stderr, "Phase 2a: Testing all %s ordered pairs of %d rules (%d hot)...\n",
		    commify((uint64_t)npairs), PairCount, HotRuleCount);
	    for (i = 0; i < Maxt; i++) {
		args[i].id = i;
		args[i].iters = 0;
		args[i].pair_start = npairs * i / Maxt;
		args[i].pair_end = npairs * (i + 1) / Maxt;
		args[i].seed = 1;
		launch(discover_worker, &args[i]);
	    }
	    x = join_all();
	}
	fprintf(stderr, "Phase 2b: Testing %s random chains (depth 2-%d)",
		commify(MaxIter), MaxDepth);
	if (SampleRate < 100.0)
	    fprintf(stderr, ", %.4f%% sample", SampleRate);
	fprintf(stderr, ", %d threads...\n", Maxt);
	for (i = 0; i < Maxt; i++) {
	    args[Maxt + i].id = i;
	    args[Maxt + i].iters = MaxIter / Maxt;
	    if (i == 0) args[Maxt + i].iters += MaxIter % Maxt;
	    args[Maxt + i].pair_start = args[Maxt + i].pair_end = 0;
	    args[Maxt + i].seed = (uint32_t)(time(NULL) ^ ((unsigned)i * 2654435761U));
	    if (args[Maxt + i].seed == 0) args[Maxt + i].seed = 1;
	    if (!Interrupted) launch(discover_worker, &args[Maxt + i]);
	    else args[Maxt + i].results = NULL;
	}
	x = join_all();
	Rulequiet = 0;

	current_utc_time(&curtime);
	wtime = (double)curtime.tv_sec + (double)(curtime.tv_nsec) / 1000000000.0;
	wtime -= (double)starttime.tv_sec + (double)(starttime.tv_nsec) / 1000000000.0;
	fprintf(stderr, "%sPhase 2 complete: %s new rules", ShowProgress ? "\r" : "",
		commify(Rulehits - p1_rulehits));
	fprintf(stderr, ", %s new matches in %.4f seconds\n",
		commify(Matchhits - p1_matchhits), wtime);
	if (ChainCompileFail)
	    fprintf(stderr, "  %s chains did not compile and were skipped\n",
		    commify(ChainCompileFail));

	/* Merge Phase 2 thread results into MRule */
	for (i = 0; i < 2 * Maxt; i++) {
	    if (!args[i].results) continue;
	    for (j = 0; j < args[i].nresults; j++) {
		JSLI(PV, MRule, (uint8_t *)args[i].results[j].chain);
		if (PV) {
		    if (*PV == 0)
			*PV = args[i].results[j].hits;
		    else
			*PV += args[i].results[j].hits;
		}
		free(args[i].results[j].chain);
	    }
	    free(args[i].results);
	}
	free(args);
    }

    /* Final output: all rules sorted by hit count (most valuable first) */
    {
	uint64_t total_rules = 0;
	uint64_t curpos;

	ruleline[0] = 0;
	JSLF(PV, MRule, (uint8_t *)ruleline);
	while (PV) { total_rules++; JSLN(PV, MRule, (uint8_t *)ruleline); }

	FinalRules = calloc(total_rules + 1, sizeof(struct RuleSort));
	if (!FinalRules) {
	    fprintf(stderr, "No memory for final rule sort\n");
	    exit(1);
	}
	ruleline[0] = 0;
	curpos = 0;
	JSLF(PV, MRule, (uint8_t *)ruleline);
	while (PV) {
	    FinalRules[curpos].count = *PV;
	    FinalRules[curpos].rule = strdup(ruleline);
	    curpos++;
	    JSLN(PV, MRule, (uint8_t *)ruleline);
	}
	qsort(FinalRules, total_rules, sizeof(struct RuleSort), rulecomp);

	/* -o stays a bare rule file: it is fed straight back to procrule and
	 * hashcat, so it must not grow a count column. */
	for (curpos = 0; curpos < total_rules; curpos++) {
	    if (MinHits && FinalRules[curpos].count < (uint64_t)MinHits) continue;
	    fprintf(Fo, "%s\n", FinalRules[curpos].rule);
	}
	fflush(Fo);

	fprintf(stderr, "\nDiscovery complete: %s rules",
		commify(total_rules));
	fprintf(stderr, ", %s total matches, sorted by hit count\n",
		commify(Matchhits));
	if (total_rules > 0) {
	    fprintf(stderr, "  Top rules:\n");
	    for (curpos = 0; curpos < total_rules && curpos < 10; curpos++)
		fprintf(stderr, "    %7llu  %s\n",
		    (long long unsigned int)FinalRules[curpos].count,
		    FinalRules[curpos].rule);
	}
    }
}


/* The mainline code.  Yeah, it's ugly, dresses poorly, and smells funny.
 *
 * But it's pretty fast.
 */

int main(int argc, char **argv) {
    struct rule_workspace _main_rule_ws, *rule_ws = &_main_rule_ws;
    struct timespec starttime,curtime, inittime;
    double wtime;
    int64_t llen, wlen, wcnt;
    uint64_t Line, Estline,  RC, Totrem;
    uint64_t work,curpos, thisnum, Currem, mask, matchlist;
    uint64_t matchunique;
    struct Linelist *cur, *next;
    int ch,  x, y, progress, Hidebit, last, forkelem;
    int curfile;
    int ErrCheck;
    int curline, numline, Linecount, dbindex, RuleFileCount;
    char *readbuf;
    struct LineInfo *readindex;
    FILE *fin, *fi, *vmfile, *rulefile, *statfile;
    uint64_t crc, memsize, memscale;
    off_t filesize, readsize;
    int HashOpt=0;
    struct JOB *job;
    struct WorkUnit *wu, *wulast;
    struct stat sb1;
    char *linein, *newline, **sorted, *thisline, *eol;
    char *ruleline,*ruleline1,*baseline,*workline, *work2line, *outline, *rulefn;
    char *s, *d;
    char *qopts;
    Pvoid_t RuleFiles;
    Word_t *PV;
    char **RuleFileList;
#ifndef _AIX
    struct option longopt[] = {
	{NULL,0,NULL,0}
    };
#endif
    struct stat statb;

    NoHEX = 0;
    statfile = NULL;
    Linefile = NULL;
    RuleFileCount = 0;
    RuleFiles = NULL;
    Match = NULL;
    Matchhits = Rulehits = 0;
    MRule = NULL;
    MRuleHi = NULL;
    Matchtot = matchlist = 0;
    rulefn = NULL;
    Fo = stdout;
    qopts = NULL;
    MaxMem = MAXCHUNK;
    ErrCheck = 1;
    DropCR = 1;
    Dedupe = 1;
    DoDebug = 0;
    SortOut = 0;
    LenMatch = 0;
    Maxdepth_global = 0;
    Workthread = 0;
    last = 99;
    mask = 0xffff;

    ruleline = malloc(MAXRULELINE+16);
    ruleline1 = malloc(MAXRULELINE+16);
    baseline = malloc(MAXRULELINE+16);
    rulefn = malloc(MAXRULELINE+16);
    workline = malloc(MAXLINE+16);
    work2line = malloc(MAXLINE+16);
    outline = malloc((MAXLINE*3)+16);
    RuleFileList = calloc(MAXRULEFILES+10,sizeof(char *));
    if (!RuleFileList || !rulefn || !ruleline || !ruleline1 || !baseline ||
	
	!work2line || !workline || !outline) {
       fprintf(stderr,"Can't allocate memory for rules!\n");
       perror("rules:");
       exit(1);
    }
    ProcMode = Hidebit =  DoCommon = 0;
    Maxt = get_nprocs();
    current_utc_time(&starttime);
    current_utc_time(&inittime);
#ifdef _AIX
    while ((ch = getopt(argc, argv, "?hvVx8uqZAEL:r:R:t:p:M:m:o:l:s:B:G:D:N:S:H:C:")) != -1) {
#else
    while ((ch = getopt_long(argc, argv, "?hvVx8uqZAEL:r:R:t:p:M:m:o:l:s:B:G:D:N:S:H:C:",longopt,NULL)) != -1) {
#endif
	switch(ch) {
	    case '?':
	    case 'h':
errexit:
                linein = Version;
                while (*linein++ != ' ');
                while (*linein++ != ' ');
                fprintf(stderr,"\nprocrule version: %s\n\n",linein);
		fprintf(stderr,"procrule [options] wordlist\n");
		fprintf(stderr,"\tOnly one wordlist can be specified.  Multiple rule files can be used.\n");
		fprintf(stderr,"\n\tstdin and stdout can be used in the place of any filename\n");
		fprintf(stderr,"-h\t\tThis help message\n");
		fprintf(stderr,"-t [num]\tMaximum number of threads to use.\n");
		fprintf(stderr,"-r [file/pipe]\tRead rules from this file or pipe.\n");
		fprintf(stderr,"-m [file]\tList of result words to match against.\n\t\tMay be specified multiple times.\n\t\tNo match file means generate all candidate words\n");
		fprintf(stderr,"-o [file/pipe]\tRedirects output from stdout to file/pipe\n");
		fprintf(stderr,"-l [file/pipe]\tLine match with in word/rule/outword\n");
		fprintf(stderr,"-s [file/pipe]\tOutput rule match statistics to file\n");
		fprintf(stderr,"-v\t\tVerbose mode.  Use multiple times for more output\n");
		fprintf(stderr,"-x\t\tDisable $HEX[] encoding on output\n");
		fprintf(stderr,"-A\t\tAudit mode: one line per (word, rule), nothing\n");
		fprintf(stderr,"\t\tsuppressed.  Where a line would be absent, a marker\n");
		fprintf(stderr,"\t\ttakes its place: :SAME output equals input, :EMPTY\n");
		fprintf(stderr,"\t\tnothing left, :REJECT a rejection rule fired,\n");
		fprintf(stderr,"\t\t:BADRULE the rule could not be used, :NEG anything\n");
		fprintf(stderr,"\t\telse.  Both engines report the same marker for the\n");
		fprintf(stderr,"\t\tsame outcome, which is what lets the two streams be\n");
		fprintf(stderr,"\t\tdiffed.  Generate mode only; forces $HEX[] on so a\n");
		fprintf(stderr,"\t\tmarker cannot be mistaken for a candidate.\n");
		fprintf(stderr,"-E\t\tRules apply to the email local part only; the domain\n");
		fprintf(stderr,"\t\tis rejoined onto each candidate after the rule.  Same\n");
		fprintf(stderr,"\t\tletter and meaning as mdxfind -E.\n");
		fprintf(stderr,"-R [file/pipe]\tAs -r, but form the DOT PRODUCT with the rules\n");
		fprintf(stderr,"\t\talready loaded: every existing rule is concatenated with\n");
		fprintf(stderr,"\t\tevery new one.  Several -R files multiply each other.\n");
		fprintf(stderr,"-8\t\tEnable UTF-8 rule support: interpret rules in UTF-32\n");
		fprintf(stderr,"\t\trather than over bytes.  -u does the same and is kept\n");
		fprintf(stderr,"\t\tfor scripts written against 1.30 and earlier, but -8\n");
		fprintf(stderr,"\t\tis the spelling to use: mdxfind spells it -8 as well,\n");
		fprintf(stderr,"\t\tsince its own -u loads a userid file.\n");
		fprintf(stderr,"\t\tPositions and lengths count grapheme clusters, marks\n");
		fprintf(stderr,"\t\tstay with their base, emoji stay whole, and an operand\n");
		fprintf(stderr,"\t\tmay be a quoted string.  See rules32(7).\n");
		fprintf(stderr,"-L [locale]\tPin the locale for case mappings with more than one\n");
		fprintf(stderr,"\t\tright answer: tr or az for Turkish and Azeri, c or root\n");
		fprintf(stderr,"\t\tfor everyone else.  Omit to emit both, which cannot miss\n");
		fprintf(stderr,"\t\ta candidate.  Implies -8.\n");
		fprintf(stderr,"-M [size]\tMemory cache size.  K, M and G suffixes accepted.\n");
		fprintf(stderr,"-p [num]\tHash prime for deduplication.\n");
		fprintf(stderr,"-B [count]\tBenchmark: apply each rule count times and report\n");
		fprintf(stderr,"\t\tnanoseconds per application.\n");
		fprintf(stderr,"-V\t\tPrint the version and exit.\n");
		fprintf(stderr,"-G [file]\tDiscovery mode: find rules that transform base words into targets\n");
		fprintf(stderr,"\t\tHonours -8: with it, discovery searches for rules in\n");
		fprintf(stderr,"\t\tUTF-32 terms and can find ones the byte engine cannot\n");
		fprintf(stderr,"\t\texpress at all.\n");
		fprintf(stderr,"-D [num]\tMax chain depth for discovery (default: 3, 1=single only)\n");
		fprintf(stderr,"-N [num]\tPhase 2 random chain iterations (default: 10000000)\n");
		fprintf(stderr,"-S [rate]\tPhase 2 word sample rate in %% (e.g. 1.0 = 1%%, default: auto)\n");
		fprintf(stderr,"-H [num]\tMinimum hit count to keep a rule (default: 0)\n");
		fprintf(stderr,"-C [list]\tRestrict discovery catalog by rule class\n");
		fprintf(stderr,"\t\t  case,affix,leet,shrink,order,other  or  no-shrink\n");
		fprintf(stderr,"-Z\t\tPrint the built-in discovery rule catalog and exit\n");
		fprintf(stderr,"-q\t\tQuiet: suppress progress meters (summaries still print)\n");

		exit(1);
		break;

	    case 'V':
		printf("procrule: %s\n", Version);
		exit(0);

	    case 'B':
		Bench = atol(optarg);
		if (Bench <=0) {
		   fprintf(stderr,"Invalid benchmark iteration: %s\n", optarg);
		   exit(1);
		}
		break;

	    case 's':
	        if (strncmp(optarg,"stdout",6) == 0) {
 		    statfile = stdout;
		    break;
		}
	        if (strncmp(optarg,"stderr",6) == 0) {
 		    statfile = stderr;
		    break;
		}
		statfile = fopen(optarg,"wb");
		if (!statfile) {
		    fprintf(stderr,"Can't open stat output file: ");
		    perror(optarg);
		    exit(1);
		}
		break;

	    case 'l':
	        if (strncmp(optarg,"stdout",6) == 0)
		    Linefile = stdout;
		else {
		    Linefile = fopen(optarg,"wb");
		    if (!Linefile) {
		        fprintf(stderr,"Can't open line output file:");
			perror(optarg);
			exit(1);
		    }
		}
		break;
	    case 'x':
		NoHEX = 1;
		break;
	    case 'u':  /* accepted alias; -8 is the spelling to use */
	    case '8':
		/* -8 ENABLES UTF-8 rule support.  -8 is the preferred letter
		 * because it is the one spelling that can mean this in BOTH
		 * tools: mdxfind's -u is already taken, where it loads a
		 * userid file.  -u was procrule's own spelling through 1.30
		 * and is still accepted, so a script written against the old
		 * binary keeps working rather than dying on an invalid option
		 * -- procrule has no userid file, so the letter is free and
		 * there is nothing for it to collide with.  Without either,
		 * the byte engine runs and rule lines carrying UTF-8
		 * extensions are refused at load. */
		Utf32Rules = 1;
		break;
	    case 'L':
		/* Implies -8. A locale means nothing to the byte engine, and
		 * silently doing nothing is the failure this suite can least
		 * afford: it looks exactly like an honest result. */
		Utf32Rules = 1;
		if (!strcasecmp(optarg,"tr") || !strcasecmp(optarg,"az") ||
		    !strcasecmp(optarg,"turkish") || !strcasecmp(optarg,"azeri"))
		    Utf32Locale = LOC_TR;
		else if (!strcasecmp(optarg,"c") || !strcasecmp(optarg,"root") ||
		         !strcasecmp(optarg,"posix") || !strcasecmp(optarg,"none"))
		    Utf32Locale = LOC_ROOT;
		else {
		    fprintf(stderr,"Unknown locale \"%s\" for -L.\n"
			"  tr, az     Turkish and Azeri dotted/dotless I\n"
			"  c, root    the mapping everyone else uses\n"
			"  omit -L    emit both, which cannot miss a candidate\n", optarg);
		    exit(1);
		}
		break;
	    case 'm':
	    	fi = fopen(optarg,"rb");
		if (!fi) {
		    fprintf(stderr,"Can't open match file: ");
		    perror(optarg);
		    goto errexit;
		}
		matchlist = 0;
		matchunique = 0;
		while (fgets(ruleline,MAXRULELINE-10,fi)) {
		    eol = findeol(ruleline,MAXRULELINE-10);
		    if (!eol) eol = ruleline+MAXRULELINE-10;
		    if (eol > (ruleline+1)) {
		        if (eol[-1] == '\r') 
			   *--eol = 0;
			else
			   *eol = 0;
		    }
		    for (x=0,s=ruleline; s < eol; s++) {
		        if ((signed char)(*s) < '!' || *s == ':') {
			    x = 1;
			    break;
			}
		    }
		    if (x) {
		        strncpy(work2line,"$HEX[",5);
			d = work2line+5;
			for (s= ruleline; s < eol; s++) {
			    sprintf(d,"%02x",(*s)&0xff);
			    d += 2;
			}
			*d++ = ']';
			*d = 0;
			JSLI(PV,Match,(uint8_t *)work2line);
		    } else {
			JSLI(PV,Match,(uint8_t *)ruleline);
		    }
		    if (!PV) {
		        fprintf(stderr,"Out of memory reading Match file %s\n",optarg);
			exit(1);
		    }
		    if (*PV == 0) {matchlist++;Matchtot++;matchunique++;}
		    *PV = *PV + 1;
		}
		fclose(fi);
		fprintf(stderr,"File %s had %"PRIu64" lines, %"PRIu64" unique lines\n",optarg,matchlist,matchunique);

		break;



	    case 'o':
	    	if (strncmp(optarg,"stdout",6) ==0) {
		    Fo = stdout;
		} else {
		    Fo = fopen(optarg,"wb");
		    if (!Fo) {
		        fprintf(stderr,"Can't open output:");
			perror(optarg);
		    }
		}
		break;
	    case 'r':
		if (optarg == NULL || strlen(optarg) < 1 || strlen(optarg) > (MAXRULELINE -10)) {
		    fprintf(stderr,"Invalid rule file: %s\n",(optarg)?optarg:"NULL");
		    goto errexit;
		}
		JSLI(PV,RuleFiles,(uint8_t *)optarg);
		if (!PV) {
		    fprintf(stderr,"Out of memory adding rule files.\n");
		    exit(1);
		}
		if (*PV == 0) {
		    RuleFileList[RuleFileCount] = strdup(optarg);
		    if (!RuleFileList[RuleFileCount]) {
		    	fprintf(stderr,"Out of memory adding rule files\n");
			exit(1);
		    }
		    RuleFileCount++;
		    if (RuleFileCount > MAXRULEFILES) {
			fprintf(stderr,"Too many -r arguments\n");
			exit(1);
		    }
		}
		*PV = *PV + 1;
		break;

	    case 'R':
		/* As -r, but forms the DOT PRODUCT with the rules already
		 * loaded.  Several -R files multiply each other. */
		if (optarg == NULL || strlen(optarg) < 1 ||
		    strlen(optarg) > (MAXRULELINE - 10)) {
		    fprintf(stderr,"Invalid -R rule file: %s\n",(optarg)?optarg:"NULL");
		    goto errexit;
		}
		if (RmulFileCount >= (int)(sizeof(RmulFile)/sizeof(RmulFile[0]))) {
		    fprintf(stderr,"Too many -R arguments\n");
		    exit(1);
		}
		RmulFile[RmulFileCount] = strdup(optarg);
		if (!RmulFile[RmulFileCount]) {
		    fprintf(stderr,"Out of memory adding -R rule file\n");
		    exit(1);
		}
		RmulFileCount++;
		break;

	    case 'p':
		HashOpt = atoi(optarg);
		if (HashOpt <= 0) {
		    fprintf(stderr,"Hash prime must be positive value\n");
		    exit(1);
		}
	        break;

	    case 'M':
	    	RC = atol(optarg);
		if (strlen(optarg)) {
		    ch = optarg[strlen(optarg)-1];
		    switch (ch) {
		        case 'k':
			case 'K':
			    RC *= 1024L;
			    break;
			case 'm':
			case 'M':
			    RC *= 1024L*1024L;
			    break;
			case 'G':
			case 'g':
			    RC *= 1024L*1024L*1024L;
			    break;
			default:
			    break;
		    }
		}
		if (RC <64*1024) {
		    fprintf(stderr,"%"PRIu64" bytes isn't going to be very effective\nTry using more than 64k\n",RC);
		}
		fprintf(stderr,"Memory for cache set to %"PRIu64" bytes (was %"PRIu64")\n",RC,MaxMem);
		MaxMem = RC;
		linein = malloc(MaxMem);
		if (!linein) {
		    fprintf(stderr,"but allocation for that much failed.  Try using a smaller amount\n");
		    exit(1);
		}
		free(linein);
		break;


	    case 'A':
		EmitAll = 1;
		NoHEX = 0;      /* markers must stay unambiguous; see the emit site */
		break;

	    /* -E: scope rules to the local part of an email address.  Same
	     * letter and same meaning as mdxfind -E, so a candidate stream
	     * generated here and piped there means one thing. */
	    case 'E':
		EmailLocal = 1;
		break;

	    case 't':
	        x = atoi(optarg);
		if (x < 1 || x > 32768) {
		    fprintf(stderr,"Maximum threads invalid: %d\n",x);
		    exit(1);
		}
		fprintf(stderr,"Maximum number of threads was %d, now %d\n",Maxt,x);
		Maxt = x;
		break;
	    case 'G':
		DiscoverFile = strdup(optarg);
		if (!DiscoverFile) {
		    fprintf(stderr,"Out of memory for -G argument\n");
		    exit(1);
		}
		/* Load target file into Match Judy, same as -m */
		fi = fopen(optarg,"rb");
		if (!fi) {
		    fprintf(stderr,"Can't open discovery target file: ");
		    perror(optarg);
		    goto errexit;
		}
		matchlist = 0;
		matchunique = 0;
		while (fgets(ruleline,MAXRULELINE-10,fi)) {
		    eol = findeol(ruleline,MAXRULELINE-10);
		    if (!eol) eol = ruleline+MAXRULELINE-10;
		    if (eol > (ruleline+1)) {
			if (eol[-1] == '\r')
			   *--eol = 0;
			else
			   *eol = 0;
		    }
		    for (x=0,s=ruleline; s < eol; s++) {
			if ((signed char)(*s) < '!' || *s == ':') {
			    x = 1;
			    break;
			}
		    }
		    if (x) {
			strncpy(work2line,"$HEX[",5);
			d = work2line+5;
			for (s= ruleline; s < eol; s++) {
			    sprintf(d,"%02x",(*s)&0xff);
			    d += 2;
			}
			*d++ = ']';
			*d = 0;
			JSLI(PV,Match,(uint8_t *)work2line);
		    } else {
			JSLI(PV,Match,(uint8_t *)ruleline);
		    }
		    if (!PV) {
			fprintf(stderr,"Out of memory reading target file %s\n",optarg);
			exit(1);
		    }
		    if (*PV == 0) {matchlist++;Matchtot++;matchunique++;}
		    *PV = *PV + 1;
		}
		fclose(fi);
		fprintf(stderr,"Target file %s: %"PRIu64" lines, %"PRIu64" unique\n",optarg,matchlist,matchunique);
		break;

	    case 'D':
		MaxDepth = atoi(optarg);
		if (MaxDepth < 1 || MaxDepth > 10) {
		    fprintf(stderr,"Invalid depth (-D): %s (must be 1-10)\n",optarg);
		    exit(1);
		}
		break;

	    case 'N':
		MaxIter = atol(optarg);
		if (MaxIter < 0) {
		    fprintf(stderr,"Invalid iteration count (-N): %s\n",optarg);
		    exit(1);
		}
		break;

	    case 'S':
		SampleRate = atof(optarg);
		if (SampleRate <= 0.0 || SampleRate > 100.0) {
		    fprintf(stderr,"Invalid sample rate (-S): %s (must be >0.0 and <=100.0)\n",optarg);
		    exit(1);
		}
		break;

	    case 'q':
		Quiet = 1;
		break;

	    case 'Z':
		DumpCatalog = 1;
		break;

	    case 'C':
		RuleClassSpec = optarg;
		break;

	    case 'H':
		MinHits = atoi(optarg);
		if (MinHits < 0) {
		    fprintf(stderr,"Invalid minimum hits (-H): %s\n",optarg);
		    exit(1);
		}
		break;

	    case 'v':
		DoDebug++;
		break;
	}
    }
    argc -= optind;
    argv += optind;

    /* Progress meters are a terminal affordance.  Redirected to a file they
     * produce one multi-kilobyte line that buries the summaries, so they are
     * suppressed unless stderr is a tty.  -q suppresses them either way. */
    ShowProgress = !Quiet && isatty(fileno(stderr));

    /* -Z answers a question about the catalog, not about any input, so it is
     * handled before the checks that demand a rule file, a target and a
     * wordlist.  Previously it sat inside run_discovery and the documented
     * standalone invocation failed. */
    if (DumpCatalog) dump_catalog();

    if (RuleFileCount == 0 && !DiscoverFile) {
	fprintf(stderr,"No rule file(s) (-r) or discovery target (-G) supplied!");
	goto errexit;
    }
    /* -r is not consulted by discovery.  Accepting it silently is how someone
     * concludes a seed rule set was tested when it never was. */
    if (DiscoverFile && RuleFileCount > 0) {
	fprintf(stderr,"Warning: -r is ignored in discovery mode (-G); the built-in catalog is always used.\n");
    }
    if (argc < 1) {
        fprintf(stderr,"Need at least an input wordlist to process.\n");
	goto errexit;
    }

    Minlen_global = (uint64_t)-1L;
    Maxlen_global = 0;
    Readbuf = malloc(MAXCHUNK+16);
    Readindex = malloc(MAXLINEPERCHUNK*2*sizeof(struct LineInfo)+16);
    Jobs = calloc(Maxt,sizeof(struct JOB));
    WUList = calloc(Maxt,sizeof(struct WorkUnit));
    FreeWaiting = new_lock(Maxt);
    WorkWaiting = new_lock(0);
    WUWaiting = new_lock(0);
    Currem_lock = new_lock(0);
    Common_lock = new_lock(0);
    ReadBuf0 = new_lock(0);
    ReadBuf1 = new_lock(0);
    Rule_lock = new_lock(0);
    if (!Readbuf || !Readindex || !WUList || !Jobs || !FreeWaiting || !WorkWaiting || !WUWaiting || !Currem_lock || !ReadBuf0 || !ReadBuf1 || !Common_lock || !Rule_lock) {
	fprintf(stderr,"Can't allocate space for jobs\n");
	fprintf(stderr,"This means that you don't have enough memory available to even\nstart processing.  Please make more memory available.\n");
	exit(1);
    }
    WorkTail = &WorkHead;
    FreeTail = &FreeHead;
    WUTail = &WUHead;
    last = ((MAXCHUNK)/Maxt)/sizeof(char *);
    y = ((MAXCHUNK)/Maxt);
    if (last < 16 || y < 16) {
	fprintf(stderr,"MAXCHUNK is set too low - please fix\n");
	exit(1);
    }
    WorkUnitSize = last;
    for (work=0,x=0; x<Maxt; x++) {
	*FreeTail = &Jobs[x];
	FreeTail = &(Jobs[x].next);
	WUList[x].Sortlist = (char **)&Readbuf[(x*sizeof(char*))*last];
	WUList[x].ssize = last;
 	WUList[x].wulock = new_lock(0);
	if (!WUList[x].wulock || WUList[x].Sortlist > (char **)(&Readbuf[MAXCHUNK])) {
	    fprintf(stderr,"Can't allocate lock for work unit\n");
	    exit(1);
	}
	Jobs[x].wu = &WUList[x];
    }



    if (strcmp(argv[0],"stdin") == 0) {
	fin = stdin;
#ifdef _WIN32
  setmode(0,O_BINARY);
#endif
    } else
	fin = fopen(argv[0],"rb");
    if (!fin) {
	fprintf(stderr,"Can't open:");
	perror(argv[0]);
	exit(1);
    }

    {
	fprintf(stderr,"Reading \"%s\"...",argv[0]);fflush(stderr);
	if (fstat(fileno(fin),&statb)) {
		fprintf(stderr,"Could not stat input file.  This is probably not good news\n");
		perror(argv[0]);
		exit(1);
	}
	if ((statb.st_mode & S_IFREG)) {
	    filesize = statb.st_size;
	    Fileinmem = malloc(filesize + 16);
	    if (!Fileinmem) {
	        fprintf(stderr,"File \"%s\" claimed to be a regular file of size %"PRIu64"\nbut not enough memory was available.  Make more memory available, or check file.\n",argv[0],filesize);
		exit (1);
	    }
	    readsize = fread(Fileinmem,1,filesize,fin);
	    if (readsize < filesize) {
	        if (readsize < 0) {
		   fprintf(stderr,"Read error on input file.\n");
		   perror(argv[0]);
		   exit(1);
		}
		if (readsize < filesize) { 
		    filesize = readsize;
		}
	    }
	} else {
	    Fileinmem = malloc(MAXCHUNK + 16);
	    filesize = 0;
	}
	Line = 0;

	while (!feof(fin)) {
	    readsize = fread(&Fileinmem[filesize],1,MAXCHUNK,fin);
	    if (readsize <= 0) {
		if (feof(fin) || readsize <0) break;
	    }
	    filesize += readsize;
	    Fileinmem = realloc(Fileinmem,filesize + MAXCHUNK + 16);
	    if (!Fileinmem) {
		fprintf(stderr,"Can't get %"PRIu64" more bytes for read buffer\n",(uint64_t)MAXCHUNK);
		fprintf(stderr,"This means that part (%"PRIu64" bytes) of the input file\nread ok, but that's not the end of the file.\nMake more memory available, or decrease the size of the input file\n",filesize);
		exit(1);
	    }
	}
	current_utc_time(&curtime);
	wtime = (double) curtime.tv_sec + (double) (curtime.tv_nsec) / 1000000000.0;
	wtime -= (double) starttime.tv_sec + (double) (starttime.tv_nsec) / 1000000000.0;
	fprintf(stderr,"%"PRIu64" bytes total in %.4f seconds\n",filesize,wtime);
	current_utc_time(&starttime);

	Fileinmem = realloc(Fileinmem,filesize + 16);
	if (!Fileinmem) {
	    fprintf(stderr,"Could not shrink memory buffer\n");
	    fprintf(stderr,"Probably a bug in the program\n");
	    exit(1);
	}
	fclose(fin);

	Fileinmem[filesize] = '\n';
	Fileend = &Fileinmem[filesize];
	Filesize = filesize;
    }
    if (ShowProgress) fprintf(stderr,"Counting lines...    ");fflush(stderr);

    WorkUnitLine = WorkUnitSize * 8;
    if (WorkUnitLine < Maxt)
	WorkUnitLine = filesize;
    thisline = Fileinmem;
    Estline = filesize / 8;
    if (Estline <10) Estline = 10;

    Sortlist = calloc(Estline,sizeof(char *));
    if (!Sortlist) {
	fprintf(stderr,"Can't allocate %s bytes for sortlist\n",commify(Estline*8));
	fprintf(stderr,"All %"PRIu64" bytes of the input file read ok, but there is\nno memory left to build the sort table.\nMake more memory available, or decrease the size of the input file\n",filesize);
	exit(1);
    }


    launch(filljob,NULL);
    for (curpos = 0; curpos < filesize; ) {
	possess(WUWaiting);
	wait_for(WUWaiting, NOT_TO_BE, 0);
	wulast = NULL;
	for (ch = 0,wu = WUHead; wu; wulast = wu, wu = wu->next) {
	    if (wu->start == curpos) {
		if ((Line+wu->count) >= (Estline-2)) {
		    if (filesize)
			RC = Estline + (((filesize - curpos)*Estline)/filesize);
		    else
			RC = Estline + wu->count;
		    if (RC < (Line+wu->count)) RC = Line+wu->count;
		    if (ProcMode == 2) {
			newline = NULL;
			y = ((RC - Estline)+16) * sizeof(char *);
			while (y > 0) {
			    x = (y > MAXCHUNK) ? MAXCHUNK : y;
			    fwrite(Readbuf,x,1,vmfile);
			    y -= x;
			}
			fflush(vmfile);
			for (x = Estline+16; x < RC+16; x++)
			    fwrite(&newline,8,1,vmfile);
			fflush(vmfile);
			Sortlist = mmap(Sortlist,sizeof(char*)*(RC+16),PROT_READ|PROT_WRITE,MAP_FILE|MAP_SHARED,fileno(vmfile),0L);
			if (Sortlist == (char **) -1L) Sortlist = NULL;
		    } else {
			Sortlist = realloc(Sortlist,(RC+16) * sizeof(char *));
		    }
		    Estline = RC;
		    if (!Sortlist) {
			fprintf(stderr,"Could not re-allocate for Sortlist\n");
			fprintf(stderr,"This means we read all %"PRIu64"bytes of the input file\nbut we ran out of memory allocating for the sort list\nMake more memory available, or decrease the size of the input file\n",filesize);
			exit(1);
		    }
		}
		if (wu->count) {
		    memcpy(&Sortlist[Line],wu->Sortlist,wu->count*sizeof(char *));
		    Line += wu->count;
		}
		curpos = wu->end;
		if (wu == WUHead) {
		    WUHead = wu->next;
		} else {
		    if (wulast != NULL) {
			wulast->next = wu->next;
		    }
		}
		if (WUTail == &(wu->next)) {
		   if (wulast == NULL)
			WUTail = &WUHead;
		   else
			WUTail = &(wulast->next);
		}
		wu->next = NULL;
		possess(wu->wulock);
		twist(wu->wulock,BY,-1);
		ch = -1;
		break;
	    }
	}
	if (ch == 0) {
	    last = peek_lock(WUWaiting);
	    wait_for(WUWaiting, NOT_TO_BE,last);
	}
	twist(WUWaiting, BY, ch);
    }
    possess(Common_lock);
    wait_for(Common_lock, TO_BE, 1);
    twist(Common_lock, BY, -1);
    possess(FreeWaiting);
    if (peek_lock(FreeWaiting) != Maxt) {
	fprintf(stderr,"Line count failure - free waiting is %ld\n",peek_lock(FreeWaiting));
	wait_for(FreeWaiting, TO_BE,Maxt);
    }
    release(FreeWaiting);
    if (ProcMode != 2) {
	Sortlist = realloc(Sortlist,(Line+16) * sizeof(char *));
    }
    if (!Sortlist) {
	fprintf(stderr,"Final Sortlist shrink failed\n");
	fprintf(stderr,"This means we read all %"PRIu64" bytes of the input file,\nand were able to create the sortlist for all %"PRIu64" lines we found\nLikely, there is a bug in the program\n",filesize,Line);
	exit(1);
    }
    Sortlist[Line] = NULL;
    current_utc_time(&curtime);
    wtime = (double) curtime.tv_sec + (double) (curtime.tv_nsec) / 1000000000.0;
    wtime -= (double) starttime.tv_sec + (double) (starttime.tv_nsec) / 1000000000.0;
    fprintf(stderr,"%sFound %"PRIu64" line%s in %.4f seconds\n",ShowProgress ? "\b\b\b\b" : "",(uint64_t)Line,(Line==1)?"":"s",wtime);
    current_utc_time(&starttime);
    Line_global = Line;

    if (Line) {
	WorkUnitLine =  WorkUnitSize * (filesize/Line);
	if (WorkUnitLine > filesize)
	    WorkUnitLine = filesize;
    }
    RC = (uint64_t)&Fileinmem[0];
    RC |= (uint64_t)&Fileinmem[filesize];
    Hidebit = (RC & (1LL<<63)) ? 0 : 1;
    if (Hidebit == 0) {
	fprintf(stderr,"Can't hide the bit\n");
	exit(1);
    }
    memsize = MAXCHUNK +
	      MAXLINEPERCHUNK*2*sizeof(struct LineInfo)+32;
    if (ProcMode != 2)
       memsize	+=
	      filesize +
	      Line * sizeof(char **);

    if (ProcMode == 0) {
	HashSize = HashMask = 0;
	HashPrime = 513;
	for (x=0; Hashsizes[x].size != 0; x++) {
	    HashPrime = Hashsizes[x].prime;
	    if ((Line*2) < Hashsizes[x].size) break;
	}
	fprintf(stderr,"Optimal HashPrime is %"PRIu64" ",HashPrime);
	HashSize = HashPrime;
	if (HashOpt) {
	    fprintf(stderr,"but user requested %d",HashOpt);
	    HashPrime = HashOpt;
	    HashSize = HashPrime;
	    for (work=1024; work && work != HashOpt; work *= 2);
	    if (work == HashOpt) {
		HashMask = work -1;
		HashSize = work;
		HashPrime = 0;
		fprintf(stderr,"\nRequested value is a power-of-two, HashMask=%"PRIu64"x",HashMask);
	    }
	}
	fprintf(stderr,"\n");

	memsize += sizeof(struct LineList *)*HashSize +
		  (Line*sizeof(struct Linelist));
    }


    for (x=0 ; x < 4; x++) {
       if (memsize < Memscale[x].size) break;
    }
    fprintf(stderr,"Estimated memory required: %s (%.02f%s)\n",
	 commify(memsize),(double)memsize/Memscale[x].scale,
	 Memscale[x].name);


    switch (ProcMode) {
    	case 0:
	    HashLine = calloc(sizeof(struct Linelist *),HashSize);
	    Linel = malloc(sizeof(struct Linelist)*(Line+2));

	    if (!HashLine ||  !Linel) {
		fprintf(stderr,"Can't allocate processing space for lines\n");
		fprintf(stderr,"Make more memory available, or consider using -b option.\n");
		exit(1);
	    }

	    Currem = 0;

	    if (ShowProgress) fprintf(stderr,"Processing input list...     ");fflush(stderr);
	    curpos = (Line / Maxt);
	    if (curpos < Maxt) curpos = Line;
	    for (work = 0; work < Line; work += curpos) {
		possess(FreeWaiting);
		wait_for(FreeWaiting, NOT_TO_BE,0);
		job = FreeHead;
		FreeHead = job->next;
		if (FreeHead == NULL) FreeTail = &FreeHead;
		twist(FreeWaiting, BY, -1);
		job->next = NULL; job->func = JOB_GENHASH; job->start = work;
		if ((work + curpos) > Line )
		    job->end = Line;
		else
		    job->end = work + curpos;
		if (Workthread < Maxt) {
		    launch(procjob,NULL);
		    Workthread++;
		}
		possess(WorkWaiting);
		*WorkTail = job;
		WorkTail = &(job->next);
		twist(WorkWaiting,BY,+1);
	    }
	    possess(FreeWaiting);
	    wait_for(FreeWaiting,TO_BE,Maxt);
	    release(FreeWaiting);

	    current_utc_time(&curtime);
	    wtime = (double) curtime.tv_sec + (double) (curtime.tv_nsec) / 1000000000.0;
	    wtime -= (double) starttime.tv_sec + (double) (starttime.tv_nsec) / 1000000000.0;
	    fprintf(stderr,"%s%"PRIu64" unique (%"PRIu64" duplicate lines) in %.4f seconds\n",ShowProgress ? "\b\b\b\b" : "",(uint64_t)Unique_global,(uint64_t)Currem_global,wtime);fflush(stderr);
	    current_utc_time(&starttime);

	    fprintf (stderr,"Occupancy is %"PRIu64"/%"PRIu64" %.04f%%, Maxdepth=%"PRIu64"\n",(uint64_t)Occ_global,HashSize ,(double)(Occ_global)*100.0 / (double)(HashSize),Maxdepth_global);
	   break;

	default:
	    fprintf(stderr,"Unknown ProcMode=%d\n",ProcMode);
	    exit(1);
    }

    Totrem = 0;
    if (Matchtot) {
        fprintf(stderr,"Matching against %"PRIu64" unique lines\n",Matchtot);
    }

    /* Discovery mode (-G): run rule discovery instead of rule file processing */
    if (DiscoverFile) {
	run_discovery(Line, ruleline, ruleline1, workline, outline);
	goto discovery_done;
    }

    if (RmulFileCount && rmul_build() < 0) exit(1);
    if (RmulCount)
	fprintf(stderr,"-R: %d multiplier rules from %d file(s); each -r rule "
		       "yields %d products\n", RmulCount, RmulFileCount, RmulCount);

    for (curfile = 0; curfile < RuleFileCount; curfile++) {
        if (strncmp(RuleFileList[curfile],"stdin",5) == 0)
	    rulefile = stdin;
	else {
	    rulefile = fopen(RuleFileList[curfile],"rb");
	    if (!rulefile) {
	        fprintf(stderr,"Can't open rule file for processing:");
		perror(RuleFileList[curfile]);
		exit(1);
	    }
	}
	fprintf(stderr,"Starting processing rule file: %s\n",RuleFileList[curfile]);

/* process rules */
	while (fgets(baseline,MAXRULELINE-10,rulefile)) {
	    int rmi, rmn, blen;
	    if (baseline[0] == '#' || baseline[0] == '\n' || baseline[0] == '\r') continue;
	    eol = findeol(baseline,MAXRULELINE-10);
	    if (!eol) eol = baseline+MAXRULELINE-10;
	    if (*eol == '\n' && eol > baseline) *eol-- = 0;
	    if (*eol == '\r' && eol > baseline) *eol-- = 0;
	    if (strlen(baseline) == 0) continue;
	    /* A no-op-only line (a bare ':') is skipped as mdxfind skips it; see
	     * noop_only.  Under -A with no -R it is kept, so that every (word,
	     * rule) pair of the file gets a line: it runs as the empty rule and
	     * reports :SAME for each word, which is the identity's honest result.
	     * Under -R it is skipped even with -A, so -A never changes which
	     * product rules exist -- only how their results are reported. */
	    if (noop_only(baseline) && !(EmitAll && RmulCount == 0)) continue;
	
	    /* -R: every base rule is concatenated with every multiplier rule,
	     * left-major, joined by a space -- which is what makes each product a
	     * RUNNABLE rule line, since the ops on a line apply left to right.
	     * With no -R this loop runs exactly once and nothing changes.
	     *
	     * The product's UTF-32-REQUIRED tag comes from compiling the COMBINED
	     * rule below, which satisfies the required OR of the parents' tags BY
	     * CONSTRUCTION: if either parent carries a UTF-8 extension the
	     * combination still carries it, so the byte compiler refuses the
	     * combination too.  Compiling is also STRICTER than ORing, because it
	     * catches a pair that is individually valid and invalid together. */
	    rmn = RmulCount ? RmulCount : 1;
	    /* The base rule's inline comment, if any, is cut before the join so
	     * it cannot comment out the multiplier rule (ruleproc.c). */
	    blen = RmulCount ? rule_join_len(baseline, (int)strlen(baseline)) : 0;
	    for (rmi = 0; rmi < rmn; rmi++) {
		if (RmulCount)
		    snprintf(ruleline1,MAXRULELINE-10,"%.*s %s",blen,baseline,Rmul[rmi]);
		else
		    strncpy(ruleline1,baseline,MAXRULELINE-10);
		ruleline1[MAXRULELINE-10] = 0;
		/* packrules compiles ruleline IN PLACE, so it needs its own copy of
		 * the product text on every pass.
		 *
		 * The newline is NOT cosmetic.  Before -R this loop read straight into
		 * ruleline with fgets and stripped the EOL from the ruleline1 COPY
		 * only, so packrules always saw a line ending in '\n' and relies on it
		 * as a terminator: `$\` compiles alone but is REFUSED when it follows a
		 * longer rule, because the operand scan runs past the text into what
		 * the previous rule left in the buffer ("Invalid position ... for z"
		 * after `r i2z r`).  Reading into baseline and copying the stripped
		 * text here removed that newline and silently dropped such rules in
		 * plain byte mode -- 1 rule of HashMob.10k.rule, 3,000 candidates on a
		 * 3,000-word list, with every later rule's output shifted.  Restore
		 * the sentinel rather than depend on buffer history. */
		snprintf(ruleline,MAXRULELINE+8,"%s\n",ruleline1);

	    /* Under -8 BOTH compilers run for every rule, because dispatch is per
	     * (word, rule) and either engine may be chosen for the same rule.  Before
	     * this, -8 skipped packrules entirely, so the byte engine had no compiled
	     * form for any rule and could never be selected under -8 at all.
	     *
	     * validrule_u32 reads ruleline1, the source copy; packrules compiles
	     * ruleline IN PLACE and destroys it, which is why that copy exists.
	     *
	     * The byte packer takes each operand as a single BYTE, so it refuses any
	     * rule whose operand is multi-byte or quoted -- an emoji append was being
	     * dropped right here before the UTF-32 engine ever saw it.  That refusal
	     * is now the TAG rather than a discard. */
	    {
		int u32_ok  = (validrule_u32(ruleline1) == 0);
		int byte_ok;
		/* Under -8 a byte-compiler refusal is the EXPECTED answer for a rule
		 * carrying a UTF-8 extension -- it is what produces the tag -- so its
		 * diagnostic is suppressed while probing.  Left audible when the UTF-32
		 * compiler also refused, because then the rule really is bad and the
		 * caret line is the only thing that says why. */
		Rulequiet = (Utf32Rules && u32_ok);
		Ruleecho = ruleline1;
		byte_ok = (packrules(ruleline) == 0);
		Rulequiet = 0;
		Ruleecho = NULL;
		if (byte_ok) {
		    strncpy(workline,"Password",9);
		    if (applyrule(workline, outline, 8, ruleline, rule_ws) == -3)
			byte_ok = 0;
		}
		if (Utf32Rules) {
		    if (!u32_ok && !byte_ok) goto badrule;
		    Rule_u32 = (!byte_ok && u32_ok);
		    /* What each compiler ACCEPTS, which is not the same question as
		     * which engine the rule REQUIRES: a rule both accept is dispatched
		     * by the word alone, and a rule only one accepts leaves no choice.
		     * pick_engine needs both facts. */
		    Rule_u32ok  = u32_ok;
		    Rule_byteok = byte_ok;
		} else {
		    /* No -8: the byte engine is the only engine, so a rule it refuses
		     * is refused outright -- the "reject UTF-8 extensions without -8"
		     * requirement, which already worked this way. */
		    if (!byte_ok) goto badrule;
		    Rule_u32 = 0;
		    Rule_u32ok = 0; Rule_byteok = 1;
		}
	    }
	    if (0) {
    badrule:
		fprintf(stderr,"Invalid rule line. Ignored.: %s\n",ruleline1);
		continue;
	    }

	    curpos = (Line / Maxt);
	    if (curpos < Maxt) curpos = Line;
	    for (work = 0; work < Line; work += curpos) {
		possess(FreeWaiting);
		wait_for(FreeWaiting, NOT_TO_BE,0);
		job = FreeHead;
		FreeHead = job->next;
		if (FreeHead == NULL) FreeTail = &FreeHead;
		twist(FreeWaiting, BY, -1);
		job->next = NULL; job->func = JOB_MATCH; job->start = work;
		job->plainrule = ruleline1; job->inrule = ruleline;
		job->rule_u32 = Rule_u32;
		job->rule_u32ok  = Rule_u32ok;
		job->rule_byteok = Rule_byteok;
		if ((work + curpos) > Line )
		    job->end = Line;
		else
		    job->end = work + curpos;
		if (Workthread < Maxt) {
		    launch(procjob,NULL);
		    Workthread++;
		}
		possess(WorkWaiting);
		*WorkTail = job;
		WorkTail = &(job->next);
		twist(WorkWaiting,BY,+1);
	    }
	    possess(FreeWaiting);
	    wait_for(FreeWaiting,TO_BE,Maxt);
	    release(FreeWaiting);
	    }   /* -R product loop */
	}
	fclose(rulefile);
	if (Matchtot) {
	    fprintf(stderr,"%"PRIu64" rules matched %"PRIu64" times against %"PRIu64" candidates\n",Rulehits,Matchhits,Matchtot);
	}
    }

discovery_done:
    current_utc_time(&curtime);
    wtime = (double) curtime.tv_sec + (double) (curtime.tv_nsec) / 1000000000.0;
    wtime -= (double) inittime.tv_sec + (double) (inittime.tv_nsec) / 1000000000.0;
    /* Report the unreachable (word, rule) pairs rather than dropping them
     * silently.  A word with a high byte that is not valid UTF-8 cannot be
     * decoded to UTF-32, and a rule the byte compiler refused cannot run on
     * bytes, so the pair has no engine.  A non-zero count here is the only
     * signal that candidates were skipped; summaries always print. */
    if (Unreachable)
	fprintf(stderr,"%ld (word,rule) pairs skipped: rule needs -8 UTF-32 and "
		       "the word is not valid UTF-8\n", Unreachable);
    fprintf(stderr,"Total runtime %.4f seconds\n",wtime);

    if (DoDebug || (Matchtot && statfile)) {
	FinalRules = calloc(Rulehits +1, sizeof(struct RuleSort));
	if (!FinalRules) {
	    fprintf(stderr,"No memory for final sort of rules\n");
	    exit(1);
	}
  	ruleline[0] = 0;
	curpos = 0;
	JSLF(PV,MRule,(uint8_t *)ruleline);
	while (PV) {
	    if (curpos > Rulehits) {
	       fprintf(stderr,"Invalid number of final rules found. Bug.\n");
	       exit(1);
	    }
	    FinalRules[curpos].count = *PV;
	    FinalRules[curpos].rule = strdup(ruleline);
	    if (!FinalRules[curpos].rule) {
	        fprintf(stderr,"No memory for final sort\n");
		exit(1);
	    }
	    curpos++;
	    JSLN(PV,MRule,(uint8_t *)ruleline);
	}
	qsort(FinalRules,Rulehits,sizeof(struct RuleSort),rulecomp);
	if (DoDebug) fprintf(stderr,"\n  Count\tRule line\n");
	if (statfile) fprintf(statfile,"#Matching rules for all matched words\n");
	for (curpos = 0; curpos < Rulehits; curpos++) {
	    if (MinHits && FinalRules[curpos].count < (uint64_t)MinHits) continue;
	    if (DoDebug) 
	        fprintf(stderr,"%7llu\t%s\n",(long long unsigned int)FinalRules[curpos].count,FinalRules[curpos].rule);
	    /* count first: a bare rule list cannot be ranked, and the hit count is
	     * the only thing separating a generator from a truncation coincidence. */
	    if (statfile) {
		Word_t *HV;
		JSLG(HV, MRuleHi, (uint8_t *)FinalRules[curpos].rule);
		fprintf(statfile,"%llu\t%s%s\n",
			(long long unsigned int)FinalRules[curpos].count,
			FinalRules[curpos].rule, HV ? "\tnon-ascii" : "");
	    }
	}
	if (statfile) fclose(statfile);
    }

    fclose(Fo);
    if (Linefile) fclose(Linefile);
	       

	


    if (Workthread && !DiscoverFile) {
	possess(FreeWaiting);
	wait_for(FreeWaiting, NOT_TO_BE,0);
	job = FreeHead;
	FreeHead = job->next;
	if (FreeHead == NULL) FreeTail = &FreeHead;
	twist(FreeWaiting, BY, -1);
	job->next = NULL;
	job->func = JOB_DONE;
	possess(WorkWaiting);
	*WorkTail = job;
	WorkTail = &(job->next);
	twist(WorkWaiting,BY,+1);
	x = join_all();
    }


    return(0);
}











