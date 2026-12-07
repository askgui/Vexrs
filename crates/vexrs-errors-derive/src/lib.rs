//! Proc-macro `#[derive(VexrsError)]` enforcing gRPC codes and static public error messages.
//!
//! Exige `#[code(...)]` e `#[public("...")]` (exceto `#[code(Internal)]`) em todas
//! as variantes de um enum. Qualquer omissão é erro de compilação.

use proc_macro::TokenStream;
use quote::quote;
use syn::{parse_macro_input, Attribute, Data, DeriveInput, Error, Fields, Ident, LitStr};

const VALID_CODES: &[&str] = &[
    "Ok",
    "Cancelled",
    "Unknown",
    "InvalidArgument",
    "DeadlineExceeded",
    "NotFound",
    "AlreadyExists",
    "PermissionDenied",
    "ResourceExhausted",
    "FailedPrecondition",
    "Aborted",
    "OutOfRange",
    "Unimplemented",
    "Internal",
    "Unavailable",
    "DataLoss",
    "Unauthenticated",
];

fn parse_code_attr(attr: &Attribute) -> syn::Result<Ident> {
    let ident: Ident = attr.parse_args()?;
    let name = ident.to_string();
    if !VALID_CODES.contains(&name.as_str()) {
        return Err(Error::new_spanned(
            &ident,
            format!(
                "código gRPC inválido `{}` em #[code(...)]; valores aceitos: {}",
                name,
                VALID_CODES.join(", ")
            ),
        ));
    }
    Ok(ident)
}

fn parse_public_attr(attr: &Attribute) -> syn::Result<LitStr> {
    let lit: LitStr = attr.parse_args()?;
    if lit.value().trim().is_empty() {
        return Err(Error::new_spanned(
            &lit,
            "#[public(\"...\")] não pode ser vazio; use um texto público descritivo",
        ));
    }
    Ok(lit)
}

fn parse_origin_attr(attr: &Attribute) -> syn::Result<LitStr> {
    let lit: LitStr = attr.parse_args()?;
    let val = lit.value();
    let valid = !val.is_empty()
        && val
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.');
    if !valid {
        return Err(Error::new_spanned(
            &lit,
            "#[origin(\"...\")] deve ser não vazio e conter apenas [a-z0-9_.]+ (ex.: \"notes.only_author_can_delete\")",
        ));
    }
    Ok(lit)
}

fn variant_pattern(
    enum_ident: &Ident,
    var_ident: &Ident,
    fields: &Fields,
) -> proc_macro2::TokenStream {
    match fields {
        Fields::Unit => quote!(#enum_ident::#var_ident),
        Fields::Unnamed(_) => quote!(#enum_ident::#var_ident(..)),
        Fields::Named(_) => quote!(#enum_ident::#var_ident { .. }),
    }
}

#[proc_macro_derive(VexrsError, attributes(code, public, origin))]
pub fn derive_vexrs_error(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand(input) {
        Ok(tokens) => tokens.into(),
        Err(err) => err.to_compile_error().into(),
    }
}

fn expand(input: DeriveInput) -> syn::Result<proc_macro2::TokenStream> {
    let enum_ident = &input.ident;
    let Data::Enum(data_enum) = &input.data else {
        return Err(Error::new_spanned(
            &input,
            "#[derive(VexrsError)] só pode ser aplicado a enums",
        ));
    };

    let mut code_arms = Vec::with_capacity(data_enum.variants.len());
    let mut public_arms = Vec::with_capacity(data_enum.variants.len());
    let mut origin_arms = Vec::with_capacity(data_enum.variants.len());

    for variant in &data_enum.variants {
        let var_ident = &variant.ident;
        let mut code_ident: Option<Ident> = None;
        let mut public_lit: Option<LitStr> = None;
        let mut origin_lit: Option<LitStr> = None;

        for attr in &variant.attrs {
            if attr.path().is_ident("code") {
                if code_ident.is_some() {
                    return Err(Error::new_spanned(attr, "atributo #[code(...)] duplicado"));
                }
                code_ident = Some(parse_code_attr(attr)?);
            } else if attr.path().is_ident("public") {
                if public_lit.is_some() {
                    return Err(Error::new_spanned(
                        attr,
                        "atributo #[public(...)] duplicado",
                    ));
                }
                public_lit = Some(parse_public_attr(attr)?);
            } else if attr.path().is_ident("origin") {
                if origin_lit.is_some() {
                    return Err(Error::new_spanned(
                        attr,
                        "atributo #[origin(...)] duplicado",
                    ));
                }
                origin_lit = Some(parse_origin_attr(attr)?);
            }
        }

        let Some(code) = code_ident else {
            return Err(Error::new_spanned(
                variant,
                format!(
                    "variante `{}` precisa declarar #[code(...)] (ex.: #[code(NotFound)])",
                    var_ident
                ),
            ));
        };

        let is_internal = code == "Internal";
        if is_internal {
            if let Some(lit) = public_lit {
                return Err(Error::new_spanned(
                    lit,
                    "variantes #[code(Internal)] usam mensagem pública fixa e não devem declarar #[public(...)]",
                ));
            }
        } else if public_lit.is_none() {
            return Err(Error::new_spanned(
                variant,
                format!(
                    "variante `{}` precisa declarar #[public(\"...\")] com literal estático (obrigatório exceto para #[code(Internal)])",
                    var_ident
                ),
            ));
        }

        let pat = variant_pattern(enum_ident, var_ident, &variant.fields);
        code_arms.push(quote!(#pat => ::vexrs_errors::Code::#code));
        match public_lit {
            Some(lit) => {
                public_arms.push(quote!(#pat => ::core::option::Option::Some(#lit)));
            }
            None => {
                public_arms.push(quote!(#pat => ::core::option::Option::None));
            }
        }
        match origin_lit {
            Some(lit) => {
                origin_arms.push(quote!(#pat => ::core::option::Option::Some(#lit)));
            }
            None => {
                origin_arms.push(quote!(#pat => ::core::option::Option::None));
            }
        }
    }

    let (impl_generics, ty_generics, where_clause) = input.generics.split_for_impl();

    Ok(quote! {
        impl #impl_generics ::vexrs_errors::VexrsError for #enum_ident #ty_generics #where_clause {
            fn code(&self) -> ::vexrs_errors::Code {
                match self {
                    #(#code_arms,)*
                }
            }

            fn public_message(&self) -> ::core::option::Option<&'static str> {
                match self {
                    #(#public_arms,)*
                }
            }

            fn internal_origin(&self) -> ::core::option::Option<&'static str> {
                match self {
                    #(#origin_arms,)*
                }
            }
        }

        impl #impl_generics ::core::convert::From<#enum_ident #ty_generics>
            for ::vexrs_errors::tonic::Status
        #where_clause
        {
            fn from(err: #enum_ident #ty_generics) -> Self {
                ::vexrs_errors::to_tonic_status(&err)
            }
        }
    })
}
