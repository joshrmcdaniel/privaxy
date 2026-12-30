use super::{ManagementError, PrivaxyHandle, Result};
use filterlists_api as catalog;

fn catalog_error(error: catalog::FilterListError) -> ManagementError {
    ManagementError::Upstream(error.to_string())
}

impl PrivaxyHandle {
    pub async fn catalog_filter(&self, id: u32) -> Result<catalog::FilterDetails> {
        catalog::get_filter_information(catalog::FilterArgs::U32(id))
            .await
            .map_err(catalog_error)
    }

    pub async fn catalog_filters(&self) -> Result<Vec<catalog::Filter>> {
        catalog::get_filters().await.map_err(catalog_error)
    }

    pub async fn catalog_syntaxes(&self) -> Result<Vec<catalog::FilterListSyntax>> {
        catalog::get_syntaxes().await.map_err(catalog_error)
    }

    pub async fn catalog_languages(&self) -> Result<Vec<catalog::FilterLanguage>> {
        catalog::get_languages().await.map_err(catalog_error)
    }

    pub async fn catalog_tags(&self) -> Result<Vec<catalog::FilterTag>> {
        catalog::get_tags().await.map_err(catalog_error)
    }

    pub async fn catalog_licenses(&self) -> Result<Vec<catalog::FilterLicense>> {
        catalog::get_licenses().await.map_err(catalog_error)
    }
}
