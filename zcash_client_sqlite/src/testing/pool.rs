//! Test logic involving a single shielded pool.
//!
//! Generalised for sharing across the Sapling and Orchard implementations.

use core::num::NonZeroU32;

use crate::{
    SAPLING_TABLES_PREFIX,
    error::SqliteClientError,
    testing::{BlockCache, db::TestDbFactory},
};
use zcash_client_backend::data_api::{
    WalletRead, WalletWrite,
    anchor_retention::AnchorRetentionInterval,
    chain::{self, ChainState, error::Error},
    testing::{
        AddressType,
        pool::{InputTrust, ShieldedPoolTester, dsl::TestDsl},
        sapling::SaplingPoolTester,
    },
};

use zcash_protocol::{
    consensus::{NetworkUpgrade, Parameters},
    value::Zatoshis,
};
#[cfg(feature = "orchard")]
use {
    crate::ORCHARD_TABLES_PREFIX,
    zcash_client_backend::data_api::testing::orchard::OrchardPoolTester,
    zcash_protocol::ShieldedPool,
};
#[cfg(feature = "transparent-inputs")]
use {proptest::test_runner::Config as ProptestConfig, rusqlite::named_params};

pub(crate) trait ShieldedPoolPersistence {
    const TABLES_PREFIX: &'static str;
}

impl ShieldedPoolPersistence for SaplingPoolTester {
    const TABLES_PREFIX: &'static str = SAPLING_TABLES_PREFIX;
}

#[cfg(feature = "orchard")]
impl ShieldedPoolPersistence for OrchardPoolTester {
    const TABLES_PREFIX: &'static str = ORCHARD_TABLES_PREFIX;
}

pub(crate) fn received_outputs_exclude_outputs_to_outside_recipients<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::received_outputs_exclude_outputs_to_outside_recipients::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn send_single_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_single_step_proposed_transfer::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn send_max_to_pq_p2sh_only_address() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::send_max_to_pq_p2sh_only_address(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn proposal_to_pq_p2sh_receiver_survives_encoding() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::proposal_to_pq_p2sh_receiver_survives_encoding(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn pay_p2pkh_and_pq_p2sh_together() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::pay_p2pkh_and_pq_p2sh_together(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn pay_pq_p2sh_only_address() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::pay_pq_p2sh_only_address(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(all(feature = "orchard", feature = "pczt-tests"))]
pub(crate) fn pczt_pays_pq_p2sh_receiver() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::pczt_pays_pq_p2sh_receiver(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn proposal_to_pq_p2sh_only_address_is_unsupported() {
    zcash_client_backend::data_api::testing::pool::pq_p2sh::proposal_to_pq_p2sh_only_address_is_unsupported(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn create_to_address_respects_recipient_expiry<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::create_to_address_respects_recipient_expiry::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn create_proposed_transactions_uses_nu7_default_expiry<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::create_proposed_transactions_uses_nu7_default_expiry::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "pczt-tests")]
pub(crate) fn create_pczt_uses_nu7_default_expiry<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::create_pczt_uses_nu7_default_expiry::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn proposal_fee_is_fixed_at_its_target_height_across_fee_reduction<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::proposal_fee_is_fixed_at_its_target_height_across_fee_reduction::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn dust_threshold_follows_marginal_fee_at_target_height<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::dust_threshold_follows_marginal_fee_at_target_height::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn canonical_crossing_fee_follows_marginal_fee_at_target_height() {
    zcash_client_backend::data_api::testing::pool::canonical_crossing_fee_follows_marginal_fee_at_target_height(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn scan_full_block_detects_outputs<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::scan_full_block_detects_outputs::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn spend_max_spendable_single_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_max_spendable_single_step_proposed_transfer::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn spend_everything_single_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_everything_single_step_proposed_transfer::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn send_max_spends_inputs_across_pools<
    P0: ShieldedPoolTester,
    P1: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::send_max_spends_inputs_across_pools::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn transfer_grows_across_pools_at_a_dust_shortfall<
    P0: ShieldedPoolTester,
    P1: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::transfer_grows_across_pools_at_a_dust_shortfall::<
        P0,
        P1,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(feature = "orchard")]
pub(crate) fn transfer_fails_across_pools_at_a_dust_shortfall<
    P0: ShieldedPoolTester,
    P1: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::transfer_fails_across_pools_at_a_dust_shortfall::<
        P0,
        P1,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn send_max_fee_overflow_is_an_error<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_fee_overflow_is_an_error::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(not(feature = "transparent-inputs"))]
pub(crate) fn send_max_to_tex_fails_without_transparent_inputs<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_to_tex_fails_without_transparent_inputs::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn send_max_spendable_to_transparent<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_spendable_to_transparent::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn fails_to_send_max_to_transparent_with_memo<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::fails_to_send_max_spendable_to_transparent_with_memo::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(not(feature = "orchard"))]
pub(crate) fn send_max_delivers_via_sapling_when_orchard_is_unavailable<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_delivers_via_sapling_when_orchard_is_unavailable::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(not(feature = "orchard"))]
pub(crate) fn send_max_to_orchard_only_ua_fails_without_orchard<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_to_orchard_only_ua_fails_without_orchard::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn send_max_fails_when_balance_is_consumed_by_fees<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_fails_when_balance_is_consumed_by_fees::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

// Registered for Orchard only: a Sapling wallet needs about 5,200 notes to exceed the block size.
#[cfg(feature = "orchard")]
pub(crate) fn send_max_exceeding_the_block_size_limit_is_an_error<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_max_exceeding_the_block_size_limit_is_an_error::<
        T,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn send_max_proposal_fails_when_unconfirmed_funds_present<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_everything_proposal_fails_when_unconfirmed_funds_present::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn insufficient_funds_counts_transparent_inputs<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::insufficient_funds_counts_transparent_inputs::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn spend_everything_multi_step_many_notes_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_everything_multi_step_many_notes_proposed_transfer::<
        T,
        _,
    >(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn spend_everything_multi_step_with_marginal_notes_proposed_transfer<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::spend_everything_multi_step_with_marginal_notes_proposed_transfer::<
        T,
        _,
    >(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn spend_everything_multi_step_single_note_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_everything_multi_step_single_note_proposed_transfer::<
        T,
        _,
    >(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn send_with_multiple_change_outputs<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_with_multiple_change_outputs::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn send_multi_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::send_multi_step_proposed_transfer::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
        |e, _, expected_bad_index| {
            matches!(
                e,
                crate::error::SqliteClientError::ReachedGapLimit(_, bad_index)
                if bad_index == &expected_bad_index)
        },
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn expired_shielded_funded_tex_transfer_releases_its_ephemeral_address<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::expired_shielded_funded_tex_transfer_releases_its_ephemeral_address::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn absence_observed_on_a_discarded_chain_does_not_release_an_ephemeral_address<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::absence_observed_on_a_discarded_chain_does_not_release_an_ephemeral_address::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn spend_all_funds_single_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_all_funds_single_step_proposed_transfer::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn spend_all_funds_multi_step_proposed_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_all_funds_multi_step_proposed_transfer::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn proposal_fails_if_not_all_ephemeral_outputs_consumed<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::proposal_fails_if_not_all_ephemeral_outputs_consumed::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn create_to_address_fails_on_incorrect_usk<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::create_to_address_fails_on_incorrect_usk::<T, _>(
        TestDbFactory::default(),
    )
}

pub(crate) fn proposal_fails_with_no_blocks<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::proposal_fails_with_no_blocks::<T, _>(
        TestDbFactory::default(),
    )
}

pub(crate) fn spend_fails_on_unverified_notes<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_fails_on_unverified_notes::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn ovk_policy_prevents_recovery_from_chain<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::ovk_policy_prevents_recovery_from_chain::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn spend_succeeds_to_t_addr_zero_change<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spend_succeeds_to_t_addr_zero_change::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn change_note_spends_succeed<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::change_note_spends_succeed::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn account_deletion<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::account_deletion::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn account_deletion_with_internal_transfer<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::account_deletion_with_internal_transfer::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn account_rename<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::account_rename::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn external_address_change_spends_detected_in_restore_from_seed<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::external_address_change_spends_detected_in_restore_from_seed::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[allow(dead_code)]
pub(crate) fn zip317_spend<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::zip317_spend::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool<T: ShieldedPoolTester>(
    to_pool: zcash_protocol::ShieldedPool,
) {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
        to_pool,
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_consolidates_source_addresses<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_consolidates_source_addresses::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_threshold_and_dust<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_threshold_and_dust::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_counts_locked_and_unconfirmed<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_counts_locked_and_unconfirmed::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_input_cap<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_input_cap::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_rejects_foreign_source<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_rejects_foreign_source::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

#[cfg(all(feature = "transparent-inputs", feature = "orchard"))]
pub(crate) fn shield_transparent_to_pool_without_receiver_fails() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_without_receiver_fails(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(all(feature = "transparent-inputs", feature = "orchard"))]
pub(crate) fn shield_transparent_to_pool_follows_ironwood_activation<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_follows_ironwood_activation::<T, _, _>(
        TestDbFactory::default,
        BlockCache::new,
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_follows_nu8_activation() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_follows_nu8_activation(
        TestDbFactory::default,
        BlockCache::new,
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_checks_inputs_selected_after_read<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_checks_inputs_selected_after_read::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_checks_everything_against_spent_inputs<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_checks_everything_against_spent_inputs::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_counts_immature_coinbase<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_counts_immature_coinbase::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_drains_input_cap_across_addresses<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_drains_input_cap_across_addresses::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_sums_funds_left_across_addresses<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_sums_funds_left_across_addresses::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_one_address_per_transaction<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_one_address_per_transaction::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_from_internal_and_ephemeral_addresses<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_from_internal_and_ephemeral_addresses::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_reads_source_list_as_set<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_reads_source_list_as_set::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_matches_model<T: ShieldedPoolTester>(
    config: ProptestConfig,
) {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_matches_model::<T, _, _>(
        TestDbFactory::default,
        BlockCache::new,
        config,
    )
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn shield_transparent_to_pool_via_pczt<T: ShieldedPoolTester>(
    to_pool: zcash_protocol::ShieldedPool,
) {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_via_pczt::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
        to_pool,
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_with_custom_fee_rule<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_with_custom_fee_rule::<
        T,
        _,
        _,
    >(TestDbFactory::default, BlockCache::new)
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_ignores_fee_rule_dust<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_ignores_fee_rule_dust::<
        T,
        _,
        _,
    >(TestDbFactory::default, BlockCache::new)
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_refuses_uneconomic_note<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_refuses_uneconomic_note::<
        T,
        _,
        _,
    >(TestDbFactory::default, BlockCache::new)
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn shield_transparent_to_pool_everything_reports_unselectable_funds<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::shield_transparent_to_pool_everything_reports_unselectable_funds::<
        T,
        _,
        _,
    >(TestDbFactory::default, BlockCache::new)
}

// FIXME: This requires fixes to the test framework.
#[allow(dead_code)]
pub(crate) fn birthday_in_anchor_shard<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::birthday_in_anchor_shard::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn checkpoint_gaps<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::checkpoint_gaps::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

/// Runs the deep-scan retention check at the ZIP 318 interval and at a short configured one, so
/// that the wallet is shown to retain exactly the grid it was configured with rather than a
/// hard-coded 144-block one.
pub(crate) fn anchor_checkpoints_retained_across_deep_scan<T: ShieldedPoolTester>() {
    for interval in [
        AnchorRetentionInterval::ZIP_318,
        AnchorRetentionInterval::custom(NonZeroU32::new(12).expect("nonzero")),
    ] {
        zcash_client_backend::data_api::testing::pool::anchor_checkpoints_retained_across_deep_scan::<
            T,
            _,
        >(TestDbFactory::default(), BlockCache::new(), interval)
    }
}

pub(crate) fn oldest_note_is_selected_first<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::oldest_note_is_selected_first::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

/// Runs the empty-boundary retention check at a short interval, so a handful of filler blocks
/// crosses two boundaries.
#[cfg(feature = "orchard")]
pub(crate) fn empty_boundary_blocks_are_checkpointed_and_retained<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::empty_boundary_blocks_are_checkpointed_and_retained::<
        T,
        _,
    >(
        TestDbFactory::default(),
        BlockCache::new(),
        AnchorRetentionInterval::custom(NonZeroU32::new(7).expect("nonzero")),
    )
}

/// Runs the below-window retention check at a short interval, so a handful of filler blocks
/// crosses two boundaries.
#[cfg(feature = "orchard")]
pub(crate) fn retained_boundaries_below_window_are_usable_anchors<T: ShieldedPoolTester>(
    scan_order: zcash_client_backend::data_api::testing::pool::BoundaryScanOrder,
) {
    zcash_client_backend::data_api::testing::pool::retained_boundaries_below_window_are_usable_anchors::<
        T,
        _,
    >(
        TestDbFactory::default(),
        BlockCache::new(),
        AnchorRetentionInterval::custom(NonZeroU32::new(7).expect("nonzero")),
        scan_order,
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn canonical_crossing_is_bucketed_and_unpadded() {
    zcash_client_backend::data_api::testing::pool::canonical_crossing_is_bucketed_and_unpadded(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn canonical_crossing_builds_at_empty_boundary_block() {
    zcash_client_backend::data_api::testing::pool::canonical_crossing_builds_at_empty_boundary_block(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

/// Deletes every checkpoint record at `height`, simulating a wallet that scanned past NU6.3
/// activation before boundary checkpointing was repaired and so is permanently missing the
/// boundary.
#[cfg(feature = "orchard")]
pub(crate) fn canonical_crossing_abandoned_without_anchor_checkpoint() {
    zcash_client_backend::data_api::testing::pool::canonical_crossing_abandoned_without_anchor_checkpoint(
        TestDbFactory::default(),
        BlockCache::new(),
        |st, height| {
            let conn = st.wallet().conn();
            for table in [
                "sapling_tree_checkpoints",
                "orchard_tree_checkpoints",
                "ironwood_tree_checkpoints",
                "sapling_tree_retained_checkpoints",
                "orchard_tree_retained_checkpoints",
                "ironwood_tree_retained_checkpoints",
            ] {
                conn.execute(
                    &format!("DELETE FROM {table} WHERE checkpoint_id = :height"),
                    rusqlite::named_params![":height": u32::from(height)],
                )
                .expect("checkpoint records can be deleted");
            }
        },
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn canonical_crossing_prefers_single_note() {
    zcash_client_backend::data_api::testing::pool::canonical_crossing_prefers_single_note(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn multi_note_crossing_is_not_bucketed() {
    zcash_client_backend::data_api::testing::pool::multi_note_crossing_is_not_bucketed(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn self_migration_keeps_spending_orchard() {
    zcash_client_backend::data_api::testing::pool::self_migration_keeps_spending_orchard(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn pool_crossing_required<P0: ShieldedPoolTester, P1: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::pool_crossing_required::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn fully_funded_fully_private<P0: ShieldedPoolTester, P1: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::fully_funded_fully_private::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(all(feature = "orchard", feature = "transparent-inputs"))]
pub(crate) fn fully_funded_send_to_t<P0: ShieldedPoolTester, P1: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::fully_funded_send_to_t::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn multi_pool_checkpoint<P0: ShieldedPoolTester, P1: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::multi_pool_checkpoint::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "orchard")]
pub(crate) fn multi_pool_checkpoints_with_pruning<
    P0: ShieldedPoolTester,
    P1: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::multi_pool_checkpoints_with_pruning::<P0, P1>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn valid_chain_states<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::valid_chain_states::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

// FIXME: This requires fixes to the test framework.
#[allow(dead_code)]
pub(crate) fn invalid_chain_cache_disconnected<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::invalid_chain_cache_disconnected::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn data_db_truncation<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::data_db_truncation::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn truncate_to_chain_state<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::truncate_to_chain_state::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn truncate_to_chain_state_below_birthday<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::truncate_to_chain_state_below_birthday::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn truncate_to_chain_state_above_scanned<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::truncate_to_chain_state_above_scanned::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

/// Regression test: a note-commitment-tree error encountered while inserting the chain-state
/// frontier during `truncate_to_chain_state` must surface as
/// [`SqliteClientError::TruncateCommitmentTree`], carrying the affected shielded pool and the
/// target height, rather than as the bare `CommitmentTree` variant (which reported only an opaque
/// tree-node address).
///
/// The error is forced by replaying the same pruned scenario as
/// [`truncate_to_chain_state_above_scanned`] (where the target-height checkpoint has been pruned,
/// so `truncate_to_chain_state` reaches `insert_frontier`) but feeding it a *foreign* frontier:
/// one captured from a second wallet that scanned the same number of blocks with different note
/// values, so it has the same tree shape but conflicting node hashes.
pub(crate) fn truncate_to_chain_state_commitment_tree_error<T: ShieldedPoolTester>() {
    // `zcash_client_backend::data_api::ll::wallet::PRUNING_DEPTH` is crate-private; mirror it
    // here. Scanning this far past the captured height guarantees its checkpoint is pruned.
    const PRUNING_DEPTH: u32 = 100;

    // Wallet A: scan blocks to populate the note commitment tree, capture a consistent chain
    // state, then scan well past the pruning depth so that the captured height's checkpoint is
    // pruned (forcing `truncate_to_chain_state` down the `insert_frontier` path).
    let mut wallet_a =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<T>();
    let activation = wallet_a
        .network()
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();
    // The first block pays wallet A's own account: with a witnessed note below the capture
    // height, the pruned checkpoint cannot be recovered from by emptying the tree, forcing
    // `truncate_to_chain_state` down the `insert_frontier` path this test exercises.
    let account_fvk_a = T::test_account_fvk(&wallet_a);
    let fvk_a = T::sk_to_fvk(&T::sk(&[1u8; 32]));
    let initial_blocks = 8u32;
    wallet_a.generate_next_block(
        &account_fvk_a,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(10_000),
    );
    for _ in 1..initial_blocks {
        wallet_a.generate_next_block(
            &fvk_a,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        );
    }
    wallet_a.scan_cached_blocks(activation, initial_blocks as usize);

    let capture_height = activation + initial_blocks - 1;
    let captured = wallet_a
        .latest_cached_block()
        .expect("should have cached blocks")
        .chain_state()
        .clone();
    assert_eq!(captured.block_height(), capture_height);

    let extra_blocks = PRUNING_DEPTH + 10;
    for _ in 0..extra_blocks {
        wallet_a.generate_next_block(
            &fvk_a,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(5_000),
        );
    }
    wallet_a.scan_cached_blocks(capture_height + 1, extra_blocks as usize);

    // Wallet B: identical structure but different note values, so its frontier at the same height
    // has the same shape with conflicting node hashes.
    let mut wallet_b =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<T>();
    let fvk_b = T::sk_to_fvk(&T::sk(&[2u8; 32]));
    for _ in 0..initial_blocks {
        wallet_b.generate_next_block(
            &fvk_b,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(7_000),
        );
    }
    wallet_b.scan_cached_blocks(activation, initial_blocks as usize);
    let foreign = wallet_b
        .latest_cached_block()
        .expect("should have cached blocks")
        .chain_state()
        .clone();
    assert_eq!(foreign.block_height(), capture_height);

    // Claim wallet A's captured height/hash, but substitute wallet B's frontier for pool `T`.
    // Neither wallet holds Ironwood notes, so the Ironwood tree is empty in either case.
    #[cfg(feature = "orchard")]
    let ironwood_initial_tree = incrementalmerkletree::frontier::Frontier::empty();
    #[cfg(feature = "orchard")]
    let bad_chain_state = match T::SHIELDED_PROTOCOL {
        ShieldedPool::Sapling => ChainState::new(
            capture_height,
            captured.block_hash(),
            foreign.final_sapling_tree().clone(),
            captured.final_orchard_tree().clone(),
            ironwood_initial_tree,
        ),
        ShieldedPool::Orchard => ChainState::new(
            capture_height,
            captured.block_hash(),
            captured.final_sapling_tree().clone(),
            foreign.final_orchard_tree().clone(),
            ironwood_initial_tree,
        ),
        ShieldedPool::Ironwood => ChainState::new(
            capture_height,
            captured.block_hash(),
            captured.final_sapling_tree().clone(),
            captured.final_orchard_tree().clone(),
            foreign.final_ironwood_tree().clone(),
        ),
    };
    #[cfg(not(feature = "orchard"))]
    let bad_chain_state = ChainState::new(
        capture_height,
        captured.block_hash(),
        foreign.final_sapling_tree().clone(),
    );

    match wallet_a
        .wallet_mut()
        .truncate_to_chain_state(bad_chain_state)
    {
        Err(SqliteClientError::TruncateCommitmentTree { pool, height, .. }) => {
            assert_eq!(pool, T::SHIELDED_PROTOCOL);
            assert_eq!(height, capture_height);
        }
        other => panic!("expected TruncateCommitmentTree error, got {other:?}"),
    }
}

/// A note commitment tree conflict encountered while storing scanned blocks via `put_blocks` is a
/// chain-continuity failure: the batch, or the `from_state` it extends, disagrees with tree state
/// the wallet already holds, so a sync loop must rewind and re-fetch rather than abort. The
/// failure is reported at the first block of the batch, and nothing from the batch is persisted.
///
/// The conflict is forced by scanning a contiguous range of wallet A's blocks but supplying a
/// `from_state` whose frontier was captured from a second wallet that scanned the same number of
/// blocks with different note values: the chain state has the same tree shape (so it passes
/// `put_blocks`' sequentiality checks) but conflicting node hashes, so `insert_frontier` inside
/// `put_blocks` fails.
pub(crate) fn put_blocks_commitment_tree_conflict_is_a_continuity_error<T: ShieldedPoolTester>() {
    // Wallet A: scan an initial range of blocks and capture its (consistent) chain state at the
    // last scanned height.
    let mut wallet_a =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<T>();
    let activation = wallet_a
        .network()
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();
    let fvk_a = T::sk_to_fvk(&T::sk(&[1u8; 32]));
    let initial_blocks = 8u32;
    for _ in 0..initial_blocks {
        wallet_a.generate_next_block(
            &fvk_a,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(10_000),
        );
    }
    wallet_a.scan_cached_blocks(activation, initial_blocks as usize);

    let from_height = activation + initial_blocks;
    let captured = wallet_a
        .latest_cached_block()
        .expect("should have cached blocks")
        .chain_state()
        .clone();
    assert_eq!(captured.block_height(), from_height - 1);

    // Generate (but do not scan) a further range of wallet A's blocks; these will be scanned with
    // the conflicting `from_state` below.
    let scan_blocks = 3u32;
    for _ in 0..scan_blocks {
        wallet_a.generate_next_block(
            &fvk_a,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(5_000),
        );
    }

    // Wallet B: identical structure but different note values, so its frontier at the same height
    // has the same shape with conflicting node hashes.
    let mut wallet_b =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<T>();
    let fvk_b = T::sk_to_fvk(&T::sk(&[2u8; 32]));
    for _ in 0..initial_blocks {
        wallet_b.generate_next_block(
            &fvk_b,
            AddressType::DefaultExternal,
            Zatoshis::const_from_u64(7_000),
        );
    }
    wallet_b.scan_cached_blocks(activation, initial_blocks as usize);
    let foreign = wallet_b
        .latest_cached_block()
        .expect("should have cached blocks")
        .chain_state()
        .clone();
    assert_eq!(foreign.block_height(), from_height - 1);

    // Build a `from_state` claiming wallet A's last-scanned height/hash, but substituting wallet
    // B's frontier for pool `T`.
    // Neither wallet holds Ironwood notes, so the Ironwood tree is empty in either case.
    #[cfg(feature = "orchard")]
    let ironwood_initial_tree = incrementalmerkletree::frontier::Frontier::empty();
    #[cfg(feature = "orchard")]
    let bad_from_state = match T::SHIELDED_PROTOCOL {
        ShieldedPool::Sapling => ChainState::new(
            from_height - 1,
            captured.block_hash(),
            foreign.final_sapling_tree().clone(),
            captured.final_orchard_tree().clone(),
            ironwood_initial_tree,
        ),
        ShieldedPool::Orchard => ChainState::new(
            from_height - 1,
            captured.block_hash(),
            captured.final_sapling_tree().clone(),
            foreign.final_orchard_tree().clone(),
            ironwood_initial_tree,
        ),
        ShieldedPool::Ironwood => ChainState::new(
            from_height - 1,
            captured.block_hash(),
            captured.final_sapling_tree().clone(),
            captured.final_orchard_tree().clone(),
            foreign.final_ironwood_tree().clone(),
        ),
    };
    #[cfg(not(feature = "orchard"))]
    let bad_from_state = ChainState::new(
        from_height - 1,
        captured.block_hash(),
        foreign.final_sapling_tree().clone(),
    );

    match wallet_a.try_scan_cached_blocks_with_state(
        from_height,
        &bad_from_state,
        scan_blocks as usize,
    ) {
        Err(Error::Scan(err)) if err.is_continuity_error() => {
            assert_eq!(err.at_height(), from_height);
        }
        other => panic!("expected a continuity error, got {other:?}"),
    }

    // Nothing from the rejected batch was persisted.
    assert_eq!(
        wallet_a
            .wallet()
            .block_max_scanned()
            .unwrap()
            .map(|meta| meta.block_height()),
        Some(from_height - 1)
    );
}

pub(crate) fn rewind_to_chain_state_deep<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::rewind_to_chain_state_deep::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn rewind_to_chain_state_shallow<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::rewind_to_chain_state_shallow::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn rewind_after_non_contiguous_scan<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::rewind_after_non_contiguous_scan::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn b_note_stable_across_rewind_below_birthday<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::b_note_stable_across_rewind_below_birthday::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn completed_shard_note_spendable_across_older_birthday_import<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::completed_shard_note_spendable_across_older_birthday_import::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn open_shard_note_spendable_across_older_birthday_import<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::open_shard_note_spendable_across_older_birthday_import::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn completed_shard_note_spendable_after_rewind_once_window_rescanned<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::completed_shard_note_spendable_after_rewind_once_window_rescanned::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn stabilized_note_rewind_above_shard_end<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::stabilized_note_rewind_above_shard_end::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn stabilized_note_rewind_un_mines_shard_completion<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::stabilized_note_rewind_un_mines_shard_completion::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn note_in_recently_completed_shard_spendable_once_confirmed<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::note_in_recently_completed_shard_spendable_once_confirmed::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn stabilized_note_spendable_across_small_tip_advance<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::stabilized_note_spendable_across_small_tip_advance::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn anchor_is_policy_depth_state_or_absent<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::anchor_is_policy_depth_state_or_absent::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn completed_shard_note_spendable_after_scanning_anchor_window<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::completed_shard_note_spendable_after_scanning_anchor_window::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn spendable_balance_agrees_with_note_selection<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::spendable_balance_agrees_with_note_selection::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn shard_completeness_derives_from_scan_queue<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::shard_completeness_derives_from_scan_queue::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn open_shard_note_spendable_across_commitment_free_stretch<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::open_shard_note_spendable_across_commitment_free_stretch::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn completed_shard_note_spendable_with_unscanned_gap_below_it<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::completed_shard_note_spendable_with_unscanned_gap_below_it::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn stabilized_note_settled_height_invalidated_by_reorg<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::stabilized_note_settled_height_invalidated_by_reorg::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn reorg_to_checkpoint<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::reorg_to_checkpoint::<T, _, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn scan_cached_blocks_allows_blocks_out_of_order<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::scan_cached_blocks_allows_blocks_out_of_order::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn scan_cached_blocks_finds_received_notes<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::scan_cached_blocks_finds_received_notes::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

// TODO: This test can probably be entirely removed, as the following test duplicates it entirely.
pub(crate) fn scan_cached_blocks_finds_change_notes<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::scan_cached_blocks_finds_change_notes::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

pub(crate) fn scan_cached_blocks_detects_spends_out_of_order<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::scan_cached_blocks_detects_spends_out_of_order::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}

pub(crate) fn metadata_queries_exclude_unwanted_notes<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::metadata_queries_exclude_unwanted_notes::<T, _, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(feature = "pczt-tests")]
pub(crate) fn pczt_single_step<P0: ShieldedPoolTester, P1: ShieldedPoolTester>(
    pin_expiry_above_target: Option<u32>,
) {
    zcash_client_backend::data_api::testing::pool::pczt_single_step::<P0, P1, _>(
        TestDbFactory::default(),
        BlockCache::new(),
        pin_expiry_above_target,
    )
}

#[cfg(feature = "transparent-inputs")]
pub(crate) fn wallet_recovery_computes_fees<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::wallet_recovery_computes_fees::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
        |db, txid| {
            db.db_mut().conn.execute(
                "UPDATE transactions
                 SET fee = NULL
                 WHERE txid = :txid",
                named_params! {
                     ":txid": txid.as_ref(),
                },
            )?;
            Ok(())
        },
    )
}

pub(crate) fn can_spend_inputs_by_confirmations_policy<T: ShieldedPoolTester>() {
    for trust in [
        InputTrust::Internal,
        InputTrust::ExternalUntrusted,
        InputTrust::ExternalTrusted,
    ] {
        zcash_client_backend::data_api::testing::pool::zip_315_confirmations_test_steps::<T>(
            TestDbFactory::default(),
            BlockCache::new(),
            trust,
        );
    }
}

pub(crate) fn receive_two_notes_with_same_value<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::receive_two_notes_with_same_value::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    )
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn immature_coinbase_outputs_are_excluded_from_note_selection<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::immature_coinbase_outputs_are_excluded_from_note_selection::<T>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn coinbase_only_filtering<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::coinbase_only_filtering::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_shielding_coinbase_succeeds<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::propose_shielding_coinbase_succeeds::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn proposal_without_confirmations_policy_builds<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::proposal_without_confirmations_policy_builds::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new());
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_shielding_coinbase_transparent_recipient_rejected<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::propose_shielding_coinbase_transparent_recipient_rejected::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_shielding_coinbase_with_memo_succeeds<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::propose_shielding_coinbase_with_memo_succeeds::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new());
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_shielding_coinbase_with_limit_truncates_inputs<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::propose_shielding_coinbase_with_limit_truncates_inputs::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_shielding_coinbase_with_zero_limit_insufficient_funds<
    T: ShieldedPoolTester,
>() {
    zcash_client_backend::data_api::testing::pool::propose_shielding_coinbase_with_zero_limit_insufficient_funds::<T, _>(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "pczt-tests", feature = "transparent-inputs"))]
pub(crate) fn propose_and_build_shielding_coinbase_succeeds<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::propose_and_build_shielding_coinbase_succeeds::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new());
}

#[cfg(all(
    feature = "orchard",
    feature = "pczt-tests",
    feature = "transparent-inputs"
))]
pub(crate) fn shielding_coinbase_to_orchard_receiver_delivers_via_ironwood() {
    zcash_client_backend::data_api::testing::pool::shielding_coinbase_to_orchard_receiver_delivers_via_ironwood(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(feature = "orchard")]
pub(crate) fn orchard_to_ironwood_payment_reports_net_value_delta() {
    zcash_client_backend::data_api::testing::pool::orchard_to_ironwood_payment_reports_net_value_delta(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(feature = "orchard")]
pub(crate) fn orchard_to_ironwood_self_migration_reports_fee_only_delta() {
    zcash_client_backend::data_api::testing::pool::orchard_to_ironwood_self_migration_reports_fee_only_delta(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

/// Tip-first sync: scan a chain-tip range, then backfill history from the tip downward.
///
/// Each block carries unrelated Sapling spends. The nullifier map has to remember
/// those spends until the birthday gap closes, and must then drop back to the
/// retention window with the freed pages returned to the file.
/// A spend scanned before its note is committed to the database, not held only
/// in the scan's memory. Reopening the file is a restart: the note scan that
/// follows must still observe the spend.
pub(crate) fn out_of_order_spend_survives_reopen() {
    use zcash_client_backend::data_api::testing::pool::ShieldedPoolTester;
    use zcash_client_backend::data_api::{Account as _, testing::AddressType};

    let mut st =
        TestDsl::with_sapling_birthday_account(TestDbFactory::file_backed(), BlockCache::new())
            .build::<SaplingPoolTester>();
    let account = st.test_account().cloned().unwrap();
    let dfvk = SaplingPoolTester::test_account_fvk(&st);
    let value = Zatoshis::const_from_u64(50_000);
    let (received_height, _, nf) =
        st.generate_next_block(&dfvk, AddressType::DefaultExternal, value);
    let not_our_key = SaplingPoolTester::sk_to_fvk(&SaplingPoolTester::sk(&[0xf5; 32]));
    let to2 = SaplingPoolTester::fvk_default_address(&not_our_key);
    let value2 = Zatoshis::const_from_u64(20_000);
    let (spent_height, _) = st.generate_next_block_spending(&dfvk, (nf, value), to2, value2);

    st.scan_cached_blocks(spent_height, 1);

    let reopened = rusqlite::Connection::open(st.wallet().data_file_path()).unwrap();
    let persisted: i64 = reopened
        .query_row("SELECT COUNT(*) FROM nullifier_map", [], |row| row.get(0))
        .unwrap();
    assert!(
        persisted > 0,
        "spend nullifier was not committed; a restart would miss it"
    );
    drop(reopened);

    st.scan_cached_blocks(received_height, 1);
    assert_eq!(
        st.get_total_balance(account.id()),
        (value - value2).unwrap()
    );
}

/// A batch that fails after the staged nullifier write rolls the blocks,
/// locators, nullifiers, and scan queue back together. The same batch then
/// commits cleanly, so leftover temporary staging rows do not get in the way.
pub(crate) fn staged_nullifier_write_rolls_back_and_retries() {
    let mut st =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<SaplingPoolTester>();
    let birthday = st
        .network()
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();

    const BLOCKS: usize = 4;
    const SPENDS: usize = 3;
    for _ in 0..BLOCKS {
        st.generate_next_block_with_unrelated_spends(SPENDS);
    }
    let queue_before = scan_queue_rows(st.wallet().conn());
    assert_eq!(table_count(st.wallet().conn(), "blocks"), 0);

    crate::FAIL_NEXT_PUT_BLOCKS_BEFORE_COMMIT.with(|flag| flag.set(true));
    let failed = st.try_scan_cached_blocks(birthday, BLOCKS);
    assert!(failed.is_err(), "the injected rollback must fail the scan");
    assert!(
        !crate::FAIL_NEXT_PUT_BLOCKS_BEFORE_COMMIT.with(|flag| flag.get()),
        "the rollback hook must run once"
    );
    assert_eq!(table_count(st.wallet().conn(), "blocks"), 0);
    assert_eq!(table_count(st.wallet().conn(), "nullifier_map"), 0);
    assert_eq!(table_count(st.wallet().conn(), "tx_locator_map"), 0);
    assert_eq!(scan_queue_rows(st.wallet().conn()), queue_before);

    st.scan_cached_blocks(birthday, BLOCKS);
    assert_eq!(
        table_count(st.wallet().conn(), "blocks"),
        i64::try_from(BLOCKS).unwrap()
    );
    assert_eq!(
        table_count(st.wallet().conn(), "nullifier_map"),
        i64::try_from(BLOCKS * SPENDS).unwrap()
    );
    assert_eq!(
        table_count(st.wallet().conn(), "tx_locator_map"),
        i64::try_from(BLOCKS).unwrap()
    );
}

fn table_count(conn: &rusqlite::Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn scan_queue_rows(conn: &rusqlite::Connection) -> Vec<(i64, i64, i64)> {
    let mut stmt = conn
        .prepare(
            "SELECT block_range_start, block_range_end, priority
             FROM scan_queue
             ORDER BY block_range_start",
        )
        .unwrap();
    stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .map(|row| row.unwrap())
        .collect()
}

pub(crate) fn tip_first_historic_nullifier_map_stays_bounded() {
    use zcash_client_backend::data_api::ll::wallet::SPEND_MAP_RETENTION_BLOCKS;

    let mut st =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<SaplingPoolTester>();
    let birthday = st
        .network()
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();

    const TOTAL: u32 = 1600;
    const TIP: u32 = 30;
    const CHUNK: u32 = 100;
    const SPENDS: usize = 12;
    for _ in 0..TOTAL {
        st.generate_next_block_with_unrelated_spends(SPENDS);
    }
    let tip = birthday + TOTAL - 1;
    crate::NULLIFIER_MAP_WRITE_NS.store(0, std::sync::atomic::Ordering::Relaxed);
    let wall_started = std::time::Instant::now();
    st.scan_cached_blocks(tip - TIP + 1, TIP as usize);

    let mut end = tip - TIP + 1;
    let mut max_rows = 0i64;
    let mut max_pages = 0i64;
    while end > birthday {
        let start = if end - birthday > CHUNK {
            end - CHUNK
        } else {
            birthday
        };
        st.scan_cached_blocks(start, usize::try_from(end - start).unwrap());
        let (rows, pages, _, _) = nullifier_map_stats(st.wallet().conn());
        max_rows = max_rows.max(rows);
        max_pages = max_pages.max(pages);
        end = start;
    }

    // One more frontier-extending block, matching a sync that keeps following the tip
    // after history connects.
    st.generate_next_block_with_unrelated_spends(SPENDS);
    st.scan_cached_blocks(tip + 1, 1);
    let (final_rows, final_pages, freelist, page_size) = nullifier_map_stats(st.wallet().conn());
    max_pages = max_pages.max(final_pages);

    let row_bound = i64::from(SPEND_MAP_RETENTION_BLOCKS + 3) * SPENDS as i64;
    assert!(
        final_rows <= row_bound,
        "nullifier_map rows {final_rows} exceeded the retention bound {row_bound}"
    );
    assert_eq!(
        freelist, 0,
        "freed nullifier-map pages were not reclaimed (pages={final_pages}, rows={final_rows})"
    );
    assert!(
        final_pages * 2 < max_pages,
        "high-water did not shrink: max_pages={max_pages} final_pages={final_pages} page_size={page_size} max_rows={max_rows} final_rows={final_rows}"
    );
    let wall_ns = wall_started.elapsed().as_nanos();
    let write_ns = crate::NULLIFIER_MAP_WRITE_NS.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!(
        "tip-first high-water max_pages={max_pages} ({:.2} MiB) final_pages={final_pages} ({:.2} MiB) max_rows={max_rows} final_rows={final_rows} page_size={page_size} nullifier_write_ms={:.1} wall_ms={:.1}",
        (max_pages * page_size) as f64 / (1024.0 * 1024.0),
        (final_pages * page_size) as f64 / (1024.0 * 1024.0),
        write_ns as f64 / 1_000_000.0,
        wall_ns as f64 / 1_000_000.0,
    );
}

/// One historic batch that starts at the birthday and runs up to an already-scanned
/// tip must not insert nullifiers the retention window will drop.
pub(crate) fn bridging_historic_batch_skips_nullifiers_below_the_floor() {
    use zcash_client_backend::data_api::ll::wallet::SPEND_MAP_RETENTION_BLOCKS;

    let mut st =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<SaplingPoolTester>();
    let birthday = st
        .network()
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();

    const TOTAL: u32 = 400;
    const TIP: u32 = 20;
    const SPENDS: usize = 10;
    for _ in 0..TOTAL {
        st.generate_next_block_with_unrelated_spends(SPENDS);
    }
    let tip = birthday + TOTAL - 1;
    let historic_end = tip - TIP + 1;
    st.scan_cached_blocks(historic_end, TIP as usize);
    let (after_tip, _, _, _) = nullifier_map_stats(st.wallet().conn());
    st.scan_cached_blocks(birthday, usize::try_from(historic_end - birthday).unwrap());
    let (rows, _, freelist, _) = nullifier_map_stats(st.wallet().conn());
    let row_bound = i64::from(SPEND_MAP_RETENTION_BLOCKS + 3) * SPENDS as i64;
    assert!(
        rows <= row_bound,
        "bridging batch left {rows} nullifiers (bound {row_bound}, tip had {after_tip})"
    );
    assert_eq!(freelist, 0, "bridging batch left {freelist} freelist pages");
}

/// Gap chunks commit every nullifier. The batch that closes the gap is composed
/// inside `transactionally`, so it does not use the connection-level `put_blocks`
/// wrapper. Pruned pages still have to be reclaimed after that outer commit.
pub(crate) fn transactionally_scoped_scan_reclaims_nullifier_pages() {
    use zcash_client_backend::data_api::ll::wallet::SPEND_MAP_RETENTION_BLOCKS;

    let mut st =
        TestDsl::with_sapling_birthday_account(TestDbFactory::default(), BlockCache::new())
            .build::<SaplingPoolTester>();
    let birthday = st
        .network()
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap();

    const TOTAL: u32 = 400;
    const TIP: u32 = 20;
    const CHUNK: u32 = 100;
    const SPENDS: usize = 20;
    for _ in 0..TOTAL {
        st.generate_next_block_with_unrelated_spends(SPENDS);
    }
    let tip = birthday + TOTAL - 1;
    st.scan_cached_blocks(tip - TIP + 1, TIP as usize);

    let mut end = tip - TIP + 1;
    let mut max_pages = 0i64;
    while end - birthday > CHUNK {
        let start = end - CHUNK;
        st.scan_cached_blocks(start, usize::try_from(end - start).unwrap());
        let (_, pages, _, _) = nullifier_map_stats(st.wallet().conn());
        max_pages = max_pages.max(pages);
        end = start;
    }

    let from_state = st.prior_chain_state(birthday);
    let limit = usize::try_from(end - birthday).unwrap();
    st.with_block_source_and_wallet(|blocks, network, wallet| {
        wallet.db_mut().transactionally(|wdb| {
            chain::scan_cached_blocks(network, blocks, wdb, birthday, &from_state, limit).map_err(
                |err| SqliteClientError::CorruptedData(format!("transaction-scoped scan: {err}")),
            )
        })
    })
    .unwrap();

    let (rows, final_pages, freelist, _) = nullifier_map_stats(st.wallet().conn());
    let row_bound = i64::from(SPEND_MAP_RETENTION_BLOCKS + 3) * SPENDS as i64;
    assert!(
        rows <= row_bound,
        "transaction-scoped bridging scan left {rows} nullifiers (bound {row_bound})"
    );
    assert!(
        final_pages < max_pages,
        "bridging batch did not shrink the file: max_pages={max_pages} final_pages={final_pages} freelist={freelist}"
    );
    assert_eq!(
        freelist, 0,
        "transaction-scoped scan left {freelist} freelist pages (max_pages={max_pages} final_pages={final_pages} rows={rows})"
    );
}

fn nullifier_map_stats(conn: &rusqlite::Connection) -> (i64, i64, i64, i64) {
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM nullifier_map", [], |row| row.get(0))
        .unwrap();
    let pages: i64 = conn
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .unwrap();
    let freelist: i64 = conn
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .unwrap();
    let page_size: i64 = conn
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .unwrap();
    (rows, pages, freelist, page_size)
}

#[cfg(feature = "orchard")]
pub(crate) fn propose_v5_payment_to_orchard_receiver_is_rejected() {
    zcash_client_backend::data_api::testing::pool::propose_v5_payment_to_orchard_receiver_is_rejected(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(all(feature = "orchard", feature = "pczt-tests"))]
pub(crate) fn create_pczt_supports_ironwood_output() {
    zcash_client_backend::data_api::testing::pool::create_pczt_supports_ironwood_output(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

#[cfg(feature = "orchard")]
pub(crate) fn proposal_records_and_serializes_proposed_version() {
    zcash_client_backend::data_api::testing::pool::proposal_records_and_serializes_proposed_version(
        TestDbFactory::default(),
        BlockCache::new(),
    );
}

pub(crate) fn reorg_below_scanned_height_is_a_continuity_error<T: ShieldedPoolTester>() {
    zcash_client_backend::data_api::testing::pool::reorg_below_scanned_height_is_a_continuity_error::<
        T,
        _,
    >(TestDbFactory::default(), BlockCache::new())
}
