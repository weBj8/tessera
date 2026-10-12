//! `#[derive(Wire)]`: field-by-field little-endian encode/decode for
//! Tessera wire messages (architecture §11.2, Appendix B).
//!
//! - Structs (named, tuple or unit): fields in declaration order.
//! - Enums: a `u8` tag followed by the variant's fields. The tag is the
//!   variant's explicit discriminant (`Variant = 3`) if given, otherwise the
//!   previous tag + 1, starting at 0. Unknown tags decode to `WireError::BadEnum`.
//!
//! `#[wire(check)]` on the type makes `decode` call `self.check()` (an
//! inherent `fn check(&self) -> Result<(), WireError>`) after decoding.
//!
//! The generated code refers to `::tess_proto::wire`, except inside the
//! `tess_proto` crate itself, which aliases itself with `extern crate self as
//! tess_proto`.

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as Ts2};
use quote::{format_ident, quote};
use syn::{Data, DeriveInput, Expr, ExprLit, Fields, Lit, parse_macro_input};

#[proc_macro_derive(Wire, attributes(wire))]
pub fn derive_wire(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand(&input) {
        Ok(ts) => ts.into(),
        Err(e) => e.to_compile_error().into(),
    }
}

fn expand(input: &DeriveInput) -> syn::Result<Ts2> {
    let name = &input.ident;
    let (ig, tg, wc) = input.generics.split_for_impl();
    let w = quote!(::tess_proto::wire);
    let check = has_check(&input.attrs)?;
    let (enc, dec, min) = match &input.data {
        Data::Struct(s) => {
            let (pat, enc, dec, min) = fields(&s.fields, &quote!(Self));
            (
                quote! { let #pat = self; #enc Ok(()) },
                quote! { Ok(#dec) },
                min,
            )
        }
        Data::Enum(e) => {
            let mut tag: u16 = 0;
            let mut first = true;
            let mut enc_arms = vec![];
            let mut dec_arms = vec![];
            let mut seen = std::collections::BTreeSet::new();
            for v in &e.variants {
                if let Some((_, d)) = &v.discriminant {
                    tag = lit_u8(d)?;
                } else if !first {
                    tag += 1;
                }
                first = false;
                if tag > 255 {
                    return Err(syn::Error::new_spanned(v, "Wire enum tag exceeds u8"));
                }
                if !seen.insert(tag) {
                    return Err(syn::Error::new_spanned(v, "duplicate Wire enum tag"));
                }
                let t = tag as u8;
                let vn = &v.ident;
                let (pat, enc, dec, _) = fields(&v.fields, &quote!(Self::#vn));
                enc_arms.push(quote! { #pat => { w.u8(#t); #enc } });
                dec_arms.push(quote! { #t => Ok(#dec), });
            }
            (
                quote! { match self { #(#enc_arms)* } Ok(()) },
                quote! {
                    match r.u8()? {
                        #(#dec_arms)*
                        _ => Err(#w::WireError::BadEnum),
                    }
                },
                quote!(1usize),
            )
        }
        Data::Union(_) => {
            return Err(syn::Error::new(
                Span::call_site(),
                "Wire cannot be derived for unions",
            ));
        }
    };
    let post = if check {
        quote! { let v = v?; v.check()?; Ok(v) }
    } else {
        quote! { v }
    };
    Ok(quote! {
        impl #ig #w::Wire for #name #tg #wc {
            const MIN_SIZE: usize = #min;
            #[allow(unused_variables)]
            fn encode(&self, w: &mut #w::Enc) -> ::core::result::Result<(), #w::WireError> {
                #enc
            }
            fn decode(r: &mut #w::Dec<'_>) -> ::core::result::Result<Self, #w::WireError> {
                let v: ::core::result::Result<Self, #w::WireError> = { #dec };
                #post
            }
        }
    })
}

/// Returns (destructuring pattern, encode stmts, constructor expr, min size).
fn fields(f: &Fields, ctor: &Ts2) -> (Ts2, Ts2, Ts2, Ts2) {
    let w = quote!(::tess_proto::wire);
    match f {
        Fields::Named(n) => {
            let ids: Vec<_> = n.named.iter().filter_map(|f| f.ident.clone()).collect();
            let tys: Vec<_> = n.named.iter().map(|f| &f.ty).collect();
            (
                quote! { #ctor { #(#ids),* } },
                quote! { #( #w::Wire::encode(#ids, w)?; )* },
                quote! { #ctor { #( #ids: <#tys as #w::Wire>::decode(r)? ),* } },
                quote! { 0usize #( + <#tys as #w::Wire>::MIN_SIZE )* },
            )
        }
        Fields::Unnamed(u) => {
            let ids: Vec<_> = (0..u.unnamed.len())
                .map(|i| format_ident!("f{i}"))
                .collect();
            let tys: Vec<_> = u.unnamed.iter().map(|f| &f.ty).collect();
            (
                quote! { #ctor ( #(#ids),* ) },
                quote! { #( #w::Wire::encode(#ids, w)?; )* },
                quote! { #ctor ( #( <#tys as #w::Wire>::decode(r)? ),* ) },
                quote! { 0usize #( + <#tys as #w::Wire>::MIN_SIZE )* },
            )
        }
        Fields::Unit => (quote!(#ctor), quote!(), quote!(#ctor), quote!(0usize)),
    }
}

fn lit_u8(e: &Expr) -> syn::Result<u16> {
    if let Expr::Lit(ExprLit {
        lit: Lit::Int(i), ..
    }) = e
    {
        return i.base10_parse::<u16>();
    }
    Err(syn::Error::new_spanned(
        e,
        "Wire enum discriminant must be an integer literal",
    ))
}

/// `#[wire(check)]`: call `self.check()` after decoding.
fn has_check(attrs: &[syn::Attribute]) -> syn::Result<bool> {
    let mut found = false;
    for a in attrs.iter().filter(|a| a.path().is_ident("wire")) {
        a.parse_nested_meta(|m| {
            if m.path.is_ident("check") {
                found = true;
                Ok(())
            } else {
                Err(m.error("unknown wire attribute"))
            }
        })?;
    }
    Ok(found)
}
