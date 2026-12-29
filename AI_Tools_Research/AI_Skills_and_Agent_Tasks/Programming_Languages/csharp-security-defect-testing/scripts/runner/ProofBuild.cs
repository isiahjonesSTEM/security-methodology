// Compiles a proof together with the code under test, with the C# compiler of the .NET SDK on this machine.
// The flagged file goes in as a marked copy: a note before each statement says that the line ran. The file itself is not changed,
// the line numbers stay the same, and a mark does nothing but write one number.
//
//   ProofBuild FOLDER-OF-ROSLYN LIST          LIST has one "key value" on each line: out, main, mark, how, source, ref, define, usings, unsafe, web, lang
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;
using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Emit;
using Microsoft.CodeAnalysis.Text;

internal static class ProofBuild
{
    private static int Main(string[] args)
    {
        AssemblyLoadContext.Default.Resolving += (context, name) =>
        {
            string path = Path.Combine(args[0], name.Name + ".dll");
            return File.Exists(path) ? context.LoadFromAssemblyPath(path) : null;
        };
        return Build(File.ReadAllLines(args[1]).Select(x => x.Split(' ', 2)).Where(x => x.Length == 2).ToLookup(x => x[0], x => x[1]));
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static int Build(ILookup<string, string> list)
    {
        LanguageVersion level = LanguageVersion.Latest;
        if (list["lang"].Any())
        {
            LanguageVersionFacts.TryParse(list["lang"].First(), out level);
        }
        var parse = new CSharpParseOptions(level, DocumentationMode.None, SourceCodeKind.Regular, list["define"]);
        string mark = list["mark"].FirstOrDefault();
        var trees = list["source"].Distinct().Select(p => CSharpSyntaxTree.ParseText(SourceText.From(File.ReadAllText(p), Encoding.UTF8), parse, p)).ToList();
        if (list["usings"].Any())
        {
            trees.Add(CSharpSyntaxTree.ParseText(SourceText.From(string.Concat(list["usings"].Select(u => "global using " + u + ";\n")), Encoding.UTF8), parse, "usings.g.cs"));
        }
        var refs = list["ref"].Select(p => MetadataReference.CreateFromFile(p)).ToList();
        bool top = trees.Any(t => ((CompilationUnitSyntax)t.GetRoot()).Members.OfType<GlobalStatementSyntax>().Any());
        var options = new CSharpCompilationOptions(top ? OutputKind.ConsoleApplication : OutputKind.DynamicallyLinkedLibrary, optimizationLevel: list["how"].FirstOrDefault() == "release" ? OptimizationLevel.Release : OptimizationLevel.Debug,
            allowUnsafe: true, nullableContextOptions: NullableContextOptions.Annotations, checkOverflow: list["how"].Contains("checked"), assemblyIdentityComparer: DesktopAssemblyIdentityComparer.Default);
        var made = CSharpCompilation.Create("proof", trees, refs, options);
        made = Generated(made, parse, list);
        if (Problems(made.GetDiagnostics()))
        {
            return 1;
        }
        var file = made.SyntaxTrees.FirstOrDefault(t => t.FilePath == mark);
        var spans = new StringBuilder();
        if (file != null)
        {
            string text = new Marker(made.GetSemanticModel(file), spans, list["marks"].FirstOrDefault() == "entry").Text(file);
            made = made.ReplaceSyntaxTree(file, CSharpSyntaxTree.ParseText(SourceText.From(text, Encoding.UTF8), parse, mark));
        }
        string target = list["out"].First();
        using (var dll = File.Create(target))
        using (var pdb = File.Create(Path.ChangeExtension(target, ".pdb")))
        {
            var got = made.Emit(dll, pdb, options: new EmitOptions(debugInformationFormat: DebugInformationFormat.PortablePdb));
            if (Problems(got.Diagnostics))
            {
                return 1;
            }
        }
        File.WriteAllText(target + ".lines", spans.ToString());
        return 0;
    }

    /// <summary>Parts of the code that .NET writes at build time, such as GeneratedRegex and JsonSerializerContext.</summary>
    private static CSharpCompilation Generated(CSharpCompilation made, CSharpParseOptions parse, ILookup<string, string> list)
    {
        var tools = new List<ISourceGenerator>();
        foreach (string path in list["generator"])
        {
            foreach (Type t in AssemblyLoadContext.Default.LoadFromAssemblyPath(path).GetTypes().Where(t => t.GetCustomAttribute<GeneratorAttribute>() != null && !t.IsAbstract))
            {
                object one = Activator.CreateInstance(t);
                tools.Add(one is IIncrementalGenerator g ? g.AsSourceGenerator() : (ISourceGenerator)one);
            }
        }
        if (tools.Count > 0)
        {
            CSharpGeneratorDriver.Create(tools, parseOptions: parse).RunGeneratorsAndUpdateCompilation(made, out var more, out _);
            made = (CSharpCompilation)more;
        }
        return made;
    }

    private static bool Problems(IEnumerable<Diagnostic> all)
    {
        var bad = all.Where(d => d.Severity == DiagnosticSeverity.Error).Take(200).ToList();
        foreach (Diagnostic d in bad)
        {
            var at = d.Location.GetLineSpan();
            Console.WriteLine($"{at.Path}({at.StartLinePosition.Line + 1}): error {d.Id}: {d.GetMessage(System.Globalization.CultureInfo.InvariantCulture)}");
        }
        return bad.Count > 0;
    }
}

internal sealed class Marker
{
    private readonly SemanticModel model;
    private readonly StringBuilder spans;
    private readonly List<(int At, int Order, string Text)> added = new();
    private readonly bool entry;
    private SyntaxTree tree;

    internal Marker(SemanticModel model, StringBuilder spans, bool entry)
    {
        this.entry = entry;
        this.model = model;
        this.spans = spans;
    }

    internal string Text(SyntaxTree file)
    {
        tree = file;
        foreach (SyntaxNode n in file.GetRoot().DescendantNodes())
        {
            if (entry && n is BlockSyntax { Parent: BaseMethodDeclarationSyntax or AccessorDeclarationSyntax or LocalFunctionStatementSyntax } body)
            {
                Entry(body);
            }
            if (entry && n is StatementSyntax and not LocalFunctionStatementSyntax || entry && n is LambdaExpressionSyntax)
            {
                continue;
            }
            switch (n)
            {
                case LocalFunctionStatementSyntax f when f.ExpressionBody != null:
                    Arrow(f.ExpressionBody, f.SemicolonToken, Nothing(f.ReturnType, f.Modifiers));
                    break;
                case BlockSyntax:
                case LocalFunctionStatementSyntax:
                case LabeledStatementSyntax:
                    break;
                case StatementSyntax s:
                    Statement(s);
                    break;
                case MethodDeclarationSyntax m when m.ExpressionBody != null:
                    Arrow(m.ExpressionBody, m.SemicolonToken, Nothing(m.ReturnType, m.Modifiers));
                    break;
                case OperatorDeclarationSyntax o when o.ExpressionBody != null:
                    Arrow(o.ExpressionBody, o.SemicolonToken, false);
                    break;
                case ConversionOperatorDeclarationSyntax o when o.ExpressionBody != null:
                    Arrow(o.ExpressionBody, o.SemicolonToken, false);
                    break;
                case ConstructorDeclarationSyntax c when c.ExpressionBody != null:
                    Arrow(c.ExpressionBody, c.SemicolonToken, true);
                    break;
                case DestructorDeclarationSyntax d when d.ExpressionBody != null:
                    Arrow(d.ExpressionBody, d.SemicolonToken, true);
                    break;
                case AccessorDeclarationSyntax a when a.ExpressionBody != null:
                    Arrow(a.ExpressionBody, a.SemicolonToken, !a.IsKind(SyntaxKind.GetAccessorDeclaration));
                    break;
                case PropertyDeclarationSyntax p when p.ExpressionBody != null:
                    Arrow(p.ExpressionBody, p.SemicolonToken, false, true);
                    break;
                case IndexerDeclarationSyntax i when i.ExpressionBody != null:
                    Arrow(i.ExpressionBody, i.SemicolonToken, false, true);
                    break;
                case PropertyDeclarationSyntax p when p.Initializer != null:
                    Value(p.Type, p.Initializer.Value);
                    break;
                case FieldDeclarationSyntax f when !f.Modifiers.Any(x => x.IsKind(SyntaxKind.ConstKeyword) || x.IsKind(SyntaxKind.FixedKeyword)):
                    foreach (var v in f.Declaration.Variables.Where(v => v.Initializer != null))
                    {
                        Value(f.Declaration.Type, v.Initializer.Value);
                    }
                    break;
                case LambdaExpressionSyntax l when l.ExpressionBody != null:
                    Lambda(l);
                    break;
            }
        }
        var text = new StringBuilder(file.GetText().ToString());
        foreach (var (at, _, more) in added.OrderByDescending(x => x.At).ThenByDescending(x => x.Order))
        {
            text.Insert(at, more);
        }
        return text.ToString();
    }

    private int Line(int at) => tree.GetLineSpan(new TextSpan(at, 0)).StartLinePosition.Line + 1;

    private void Add(int at, string text) => added.Add((at, added.Count, text));

    private string At(int at) => "global::ProofMark.At(" + Line(at) + ");";

    /// <summary>Which lines ran when this mark was passed: the statement without the blocks inside of it.</summary>
    private void Span(SyntaxNode n)
    {
        var inner = n.DescendantNodes().Where(x => x is BlockSyntax or SwitchSectionSyntax || x is StatementSyntax && x.Parent is IfStatementSyntax or ElseClauseSyntax or WhileStatementSyntax or ForStatementSyntax or ForEachStatementSyntax or DoStatementSyntax or UsingStatementSyntax or LockStatementSyntax || x.Parent is LambdaExpressionSyntax l && l.ExpressionBody == x)
            .Where(x => x != n).ToList();
        int first = Line(n.SpanStart);
        for (int i = first; i <= Line(n.Span.End); i++)
        {
            int k = i;
            if (!inner.Any(x => Line(x.SpanStart) <= k && k <= Line(x.Span.End) && k != first && !(Line(x.SpanStart) == k && tree.GetText().Lines[k - 1].Start + tree.GetText().Lines[k - 1].ToString().TakeWhile(char.IsWhiteSpace).Count() < x.SpanStart)))
            {
                spans.Append(first).Append(' ').Append(i).Append('\n');
            }
        }
    }

    /// <summary>One mark for a whole method, for defects that the marks between statements would hide.</summary>
    private void Entry(BlockSyntax body)
    {
        int first = Line(body.OpenBraceToken.SpanStart);
        for (int i = Line(body.Parent.SpanStart); i <= Line(body.Span.End); i++)
        {
            spans.Append(first).Append(' ').Append(i).Append('\n');
        }
        Add(body.OpenBraceToken.Span.End, " " + At(body.OpenBraceToken.SpanStart));
    }

    private void Statement(StatementSyntax s)
    {
        Span(s);
        if (s.Parent is BlockSyntax or SwitchSectionSyntax or GlobalStatementSyntax or LabeledStatementSyntax)
        {
            Add(s.SpanStart, At(s.SpanStart) + " ");
            return;
        }
        Add(s.SpanStart, "{ " + At(s.SpanStart) + " ");
        added.Add((s.Span.End, -added.Count, " }"));
    }

    /// <summary>Does the method give nothing back?</summary>
    private bool Nothing(TypeSyntax type, SyntaxTokenList modifiers)
    {
        var t = model.GetTypeInfo(type).Type;
        return t != null && (t.SpecialType == SpecialType.System_Void || modifiers.Any(SyntaxKind.AsyncKeyword) && t is INamedTypeSymbol { Arity: 0 });
    }

    private void Arrow(ArrowExpressionClauseSyntax a, SyntaxToken end, bool nothing, bool getter = false)
    {
        if (a.Expression is ThrowExpressionSyntax)
        {
            nothing = true;
        }
        Span(a.Expression);
        int arrow = a.ArrowToken.SpanStart;
        added.Add((arrow, added.Count, (getter ? "{ get " : "") + "{ " + At(a.Expression.SpanStart) + (nothing ? " " : " return ") + "/*"));
        added.Add((a.ArrowToken.Span.End, added.Count, "*/"));
        Add(end.Span.End, getter ? " } }" : " }");
    }

    private void Value(TypeSyntax type, ExpressionSyntax value)
    {
        var t = model.GetTypeInfo(type).Type;
        if (value is InitializerExpressionSyntax or StackAllocArrayCreationExpressionSyntax or RefExpressionSyntax || t == null || t.IsRefLikeType || t.TypeKind is TypeKind.Pointer or TypeKind.FunctionPointer or TypeKind.Error)
        {
            return;
        }
        Span(value);
        Add(value.SpanStart, "global::ProofMark.At<" + type.ToString().Replace("\r", " ").Replace("\n", " ") + ">(" + Line(value.SpanStart) + ", ");
        added.Add((value.Span.End, -added.Count, ")"));
    }

    private void Lambda(LambdaExpressionSyntax l)
    {
        var to = model.GetTypeInfo(l).ConvertedType as INamedTypeSymbol;
        if (model.GetSymbolInfo(l).Symbol is not IMethodSymbol m || to == null || to.TypeKind != TypeKind.Delegate || m.ReturnsByRef || m.ReturnsByRefReadonly || l.ExpressionBody is RefExpressionSyntax)
        {
            return;         // an expression tree, which must stay as it is
        }
        bool nothing = m.ReturnsVoid || m.IsAsync && m.ReturnType is INamedTypeSymbol { Arity: 0 } || l.ExpressionBody is ThrowExpressionSyntax;
        Span(l.ExpressionBody);
        Add(l.ExpressionBody.SpanStart, "{ " + At(l.ExpressionBody.SpanStart) + (nothing ? " " : " return "));
        added.Add((l.ExpressionBody.Span.End, -added.Count, "; }"));
    }
}
