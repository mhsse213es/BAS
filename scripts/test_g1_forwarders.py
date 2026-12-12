"""A call to a helper that writes its argument into the page is a sink.

`function put(id, html) { ... el.innerHTML = html }` was ONE sink whose right-hand side is `html`, so whatever any of
its callers passed in was never looked at: an unescaped value added to a call was invisible to the guard.
"""
import unittest

from test_g1_insert_adjacent import sinks
from test_g1_assemble_classifier_view import BASE, v, web

PUT = "function put(id, html) { var e = el(id); if (e) e.innerHTML = html; }\n"


def calls(records):
    return [r for r in records if r["op"].startswith("call:")]


class ForwarderCalls(unittest.TestCase):
    def test_each_call_is_a_sink_rated_by_what_is_passed(self):
        got = calls(sinks(PUT + "function a(r) { put('one', '<b>' + x(r.name) + '</b>'); }\n"
                          "function b(r) { put('two', '<b>' + r.name + '</b>'); }"))
        self.assertEqual([(r["function"], r["target"], r["op"]) for r in got],
                         [("a", "'one'", "call:put"), ("b", "'two'", "call:put")])
        self.assertEqual([r["category"] for r in got], ["escaped", "unescaped_html"])

    def test_a_helper_that_wraps_its_argument_in_fixed_markup_counts_too(self):
        got = calls(sinks("function prepend(id, html) { var e = el(id); "
                          "if (e && html) e.insertAdjacentHTML('afterbegin', '<div>' + html + '</div>'); }\n"
                          "function a(r) { prepend('t', '<i>' + r.name + '</i>'); }"))
        self.assertEqual([(r["op"], r["category"]) for r in got], [("call:prepend", "unescaped_html")])

    def test_a_helper_that_passes_its_argument_to_another_helper_is_followed(self):
        got = calls(sinks(PUT + "function panel(html) { put('p', html); }\n"
                          "function a(r) { panel('<b>' + r.name + '</b>'); }"))
        self.assertIn(("a", "call:panel", "unescaped_html"), [(r["function"], r["op"], r["category"]) for r in got])

    def test_a_helper_that_escapes_its_argument_is_not_a_forwarder(self):
        got = calls(sinks("function say(id, msg) { el(id).innerHTML = '<b>' + x(msg) + '</b>'; }\n"
                          "function a(r) { say('one', r.name); }"))
        self.assertEqual(got, [])

    def test_an_unreadable_argument_is_never_called_safe(self):
        got = calls(sinks(PUT + "function a(r) { put('one', `<b>${r.name}</b>`); }"))
        self.assertEqual([r["category"] for r in got], ["unclear"])


class NotACall(unittest.TestCase):
    def test_the_helper_named_in_a_comment_is_not_a_call(self):
        got = calls(sinks(PUT + "function a(r) {\n  // same as put (see above)\n  /* put('x', r.name) */\n"
                          "  var u = 'http://h'; put('one', x(r.name));\n}"))
        self.assertEqual([r["target"] for r in got], ["'one'"])


class ModuleScope(unittest.TestCase):
    def test_a_same_named_function_in_another_module_is_not_confused_with_the_helper(self):
        d = web({**BASE, "src/a.js": PUT + "function a(r) { put('one', r.html); }\n",
                 "src/b.js": "function put(k, v) { store[k] = v; }\nfunction b(r) { put('two', r.name); }\n"})
        got = calls(sinks(v.assemble(d).split("<script>\n", 1)[1].rsplit("</script>", 1)[0]))
        self.assertEqual([r["function"] for r in got], ["a"])

    def test_an_exported_helper_is_followed_into_the_module_that_imports_it(self):
        d = web({**BASE, "src/a.js": "export " + PUT,
                 "src/b.js": "import { put } from './a.js';\nfunction b(r) { put('two', '<b>' + r.name); }\n"})
        got = calls(sinks(v.assemble(d).split("<script>\n", 1)[1].rsplit("</script>", 1)[0]))
        self.assertEqual([(r["function"], r["category"]) for r in got], [("b", "unescaped_html")])


if __name__ == "__main__":
    unittest.main()
