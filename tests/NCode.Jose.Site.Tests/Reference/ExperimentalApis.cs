// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Diagnostics.CodeAnalysis;
using System.Reflection;

namespace NCode.Jose.Site.Reference;

/// <summary>
/// Reads the types and members that carry <see cref="ExperimentalAttribute"/> and the
/// public members that name an experimental type unmarked (ADR-1689 decision 3).
/// </summary>
internal static class ExperimentalApis
{
    private const BindingFlags DeclaredMembers =
        BindingFlags.Public
        | BindingFlags.NonPublic
        | BindingFlags.Instance
        | BindingFlags.Static
        | BindingFlags.DeclaredOnly;

    /// <summary>
    /// Lists each experimental type, and each experimental member of a type that isn't
    /// experimental, as its diagnostic ID, a space, its kind and its name, such as
    /// <c>NCJEXP0002 T:TokenStatusList</c>, in ordinal order.
    /// </summary>
    /// <param name="types">The types to read, such as an assembly's exported types.</param>
    /// <returns>The experimental types and members.</returns>
    public static IReadOnlyList<string> GetExperimentalApis(IEnumerable<Type> types)
    {
        var apis = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var type in types.Where(IsReadable))
        {
            if (GetDiagnosticId(type) is { } typeId)
            {
                apis.Add($"{typeId} T:{GetName(type)}");
                continue;
            }

            foreach (var member in type.GetMembers(DeclaredMembers).Where(IsVisible))
            {
                if (GetDiagnosticId(member) is { } id)
                    apis.Add($"{id} {GetKind(member)}:{GetName(type)}.{member.Name}");
            }
        }

        return [.. apis];
    }

    /// <summary>
    /// Gets the diagnostic ID of the <see cref="ExperimentalAttribute"/> a type or member
    /// carries itself, or <see langword="null"/> when it carries none.
    /// </summary>
    private static string? GetDiagnosticId(MemberInfo member) =>
        member.GetCustomAttribute<ExperimentalAttribute>(inherit: false)?.DiagnosticId;

    /// <summary>
    /// Determines whether a type is one a caller can name: not one the compiler generates,
    /// such as the marker types of an extension block, whose names hold a <c>&lt;</c>.
    /// </summary>
    private static bool IsReadable(Type type) =>
        !type.Name.Contains('<', StringComparison.Ordinal)
        && (type.DeclaringType is null || IsReadable(type.DeclaringType));

    /// <summary>
    /// Determines whether a member is a field, property, method or constructor that a
    /// caller outside its assembly can reach, leaving out accessors and operators.
    /// </summary>
    private static bool IsVisible(MemberInfo member) =>
        member switch
        {
            FieldInfo field => field.IsPublic
                || field.IsFamily
                || field.IsFamilyOrAssembly,
            PropertyInfo property => property
                .GetAccessors(nonPublic: true)
                .Any(IsReachable),
            MethodBase method => !method.IsSpecialName && IsReachable(method),
            _ => false,
        };

    /// <summary>
    /// Determines whether a caller outside its assembly can call a method.
    /// </summary>
    private static bool IsReachable(MethodBase method) =>
        method.IsPublic || method.IsFamily || method.IsFamilyOrAssembly;

    /// <summary>
    /// Gets a member's kind as a documentation ID writes it: F, P or M.
    /// </summary>
    private static string GetKind(MemberInfo member) =>
        member switch
        {
            FieldInfo => "F",
            PropertyInfo => "P",
            _ => "M",
        };

    /// <summary>
    /// Gets a type's name without its namespace, a nested type's after its outer type's.
    /// </summary>
    private static string GetName(Type type) =>
        (type.DeclaringType is { } outer ? GetName(outer) + "." : string.Empty)
        + type.Name;
}
