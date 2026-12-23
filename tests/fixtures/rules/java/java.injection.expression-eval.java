import javax.script.ScriptEngine;
import org.springframework.expression.ExpressionParser;

class Sample {
    Object case0(ScriptEngine engine, String source) throws Exception {
        // ruleid: java.injection.expression-eval
        return engine.eval(source);
    }

    Object case1(ScriptEngine engine, String field) throws Exception {
        // ruleid: java.injection.expression-eval
        return engine.eval("record." + field);
    }

    Object case2(ExpressionParser parser, String expression) throws Exception {
        // ruleid: java.injection.expression-eval
        return parser.parseExpression(expression).getValue();
    }

    Object case3(ScriptEngine engine) throws Exception {
        // ok: java.injection.expression-eval
        return engine.eval("1 + 1");
    }

    Object case4(ExpressionParser parser) throws Exception {
        // ok: java.injection.expression-eval
        return parser.parseExpression("name.length()").getValue();
    }
}
