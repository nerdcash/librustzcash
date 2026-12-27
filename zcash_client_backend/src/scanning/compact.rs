use std::{collections::HashSet, convert::TryFrom, hash::Hash};

use incrementalmerkletree::Retention;
use sapling::note_encryption::{CompactOutputDescription, SaplingDomain};
use subtle::ConditionallySelectable;

use tracing::{debug, trace, warn};
use zcash_primitives::transaction::components::sapling::zip212_enforcement;
use zcash_protocol::{
    ShieldedPool,
    consensus::{self, BlockHeight, NetworkUpgrade, TxIndex},
};

use super::{
    PositionTracker, ScanBlockError, ScanError, ScanOptions, ScanningKeys, SpendIdentifiers,
    compact_tx_shielded_outputs, find_received, find_spent,
};
use crate::{
    data_api::{BlockMetadata, ScannedBlock, ScannedBundles},
    proto::compact_formats::{ChainMetadata, CompactBlock, CompactTx},
    scan::{Batch, BatchRunner, CompactDecryptor, Tasks, parallel_try_compact_note_decryption},
    wallet::{WalletSpend, WalletTx},
};

#[cfg(feature = "transparent-inputs")]
use {
    super::find_transparent_spends,
    crate::wallet::{TransparentAddressObservation, WalletTransparentOutput},
    ::transparent::{address::TransparentAddress, bundle::OutPoint},
    zcash_keys::keys::transparent::TransparentKeyScope,
};

#[cfg(feature = "orchard")]
use {
    super::IronwoodDomain,
    orchard::{
        note_encryption::{CompactAction, OrchardDomain},
        tree::MerkleHashOrchard,
    },
};

#[cfg(not(feature = "orchard"))]
use std::marker::PhantomData;

type TaggedSaplingBatch<IvkTag> = Batch<
    IvkTag,
    SaplingDomain,
    sapling::note_encryption::CompactOutputDescription,
    CompactDecryptor,
>;
type TaggedSaplingBatchRunner<IvkTag, Tasks> = BatchRunner<
    IvkTag,
    SaplingDomain,
    sapling::note_encryption::CompactOutputDescription,
    CompactDecryptor,
    Tasks,
>;

#[cfg(feature = "orchard")]
type TaggedOrchardBatch<IvkTag> =
    Batch<IvkTag, OrchardDomain, orchard::note_encryption::CompactAction, CompactDecryptor>;
#[cfg(feature = "orchard")]
type TaggedOrchardBatchRunner<IvkTag, Tasks> = BatchRunner<
    IvkTag,
    OrchardDomain,
    orchard::note_encryption::CompactAction,
    CompactDecryptor,
    Tasks,
>;

// Ironwood outputs are decrypted under the Ironwood note-encryption domain, which is distinct from
// the Orchard domain (it accepts version 3 note plaintexts), so an Ironwood batch is a distinct
// type from an Orchard batch and requires its own task type.
#[cfg(feature = "orchard")]
type TaggedIronwoodBatch<IvkTag> =
    Batch<IvkTag, IronwoodDomain, orchard::note_encryption::CompactAction, CompactDecryptor>;
#[cfg(feature = "orchard")]
type TaggedIronwoodBatchRunner<IvkTag, Tasks> = BatchRunner<
    IvkTag,
    IronwoodDomain,
    orchard::note_encryption::CompactAction,
    CompactDecryptor,
    Tasks,
>;

pub(crate) trait SaplingTasks<IvkTag>: Tasks<TaggedSaplingBatch<IvkTag>> {}
impl<IvkTag, T: Tasks<TaggedSaplingBatch<IvkTag>>> SaplingTasks<IvkTag> for T {}

#[cfg(not(feature = "orchard"))]
pub(crate) trait OrchardTasks<IvkTag> {}
#[cfg(not(feature = "orchard"))]
impl<IvkTag, T> OrchardTasks<IvkTag> for T {}

#[cfg(feature = "orchard")]
pub(crate) trait OrchardTasks<IvkTag>: Tasks<TaggedOrchardBatch<IvkTag>> {}
#[cfg(feature = "orchard")]
impl<IvkTag, T: Tasks<TaggedOrchardBatch<IvkTag>>> OrchardTasks<IvkTag> for T {}

#[cfg(not(feature = "orchard"))]
pub(crate) trait IronwoodTasks<IvkTag> {}
#[cfg(not(feature = "orchard"))]
impl<IvkTag, T> IronwoodTasks<IvkTag> for T {}

#[cfg(feature = "orchard")]
pub(crate) trait IronwoodTasks<IvkTag>: Tasks<TaggedIronwoodBatch<IvkTag>> {}
#[cfg(feature = "orchard")]
impl<IvkTag, T: Tasks<TaggedIronwoodBatch<IvkTag>>> IronwoodTasks<IvkTag> for T {}

pub(crate) struct BatchRunners<
    IvkTag,
    TS: SaplingTasks<IvkTag>,
    TO: OrchardTasks<IvkTag>,
    TI: IronwoodTasks<IvkTag>,
> {
    sapling: TaggedSaplingBatchRunner<IvkTag, TS>,
    #[cfg(feature = "orchard")]
    orchard: TaggedOrchardBatchRunner<IvkTag, TO>,
    #[cfg(feature = "orchard")]
    ironwood: TaggedIronwoodBatchRunner<IvkTag, TI>,
    #[cfg(not(feature = "orchard"))]
    orchard: PhantomData<(TO, TI)>,
    spam_filter: Option<super::SpamFilter>,
}

impl<IvkTag, TS, TO, TI> BatchRunners<IvkTag, TS, TO, TI>
where
    IvkTag: Clone + Send + 'static,
    TS: SaplingTasks<IvkTag>,
    TO: OrchardTasks<IvkTag>,
    TI: IronwoodTasks<IvkTag>,
{
    pub(crate) fn for_keys<AccountId>(
        batch_size_threshold: usize,
        scanning_keys: &ScanningKeys<AccountId, IvkTag>,
    ) -> Self {
        BatchRunners {
            sapling: BatchRunner::new(
                batch_size_threshold,
                scanning_keys
                    .sapling()
                    .iter()
                    .map(|(id, key)| (id.clone(), key.prepare())),
            ),
            #[cfg(feature = "orchard")]
            orchard: BatchRunner::new(
                batch_size_threshold,
                scanning_keys
                    .orchard()
                    .iter()
                    .map(|(id, key)| (id.clone(), key.prepare())),
            ),
            #[cfg(feature = "orchard")]
            ironwood: BatchRunner::new(
                batch_size_threshold,
                scanning_keys
                    .ironwood()
                    .iter()
                    .map(|(id, key)| (id.clone(), key.prepare())),
            ),
            #[cfg(not(feature = "orchard"))]
            orchard: PhantomData,
            spam_filter: None,
        }
    }

    /// Enables the sandblast trial-decryption filter for subsequent blocks.
    ///
    /// `None` restores the default, which decrypts every output.
    pub(crate) fn set_spam_filter(&mut self, spam_filter: Option<super::SpamFilter>) {
        self.spam_filter = spam_filter;
    }

    pub(crate) fn flush(&mut self) {
        self.sapling.flush();
        #[cfg(feature = "orchard")]
        self.orchard.flush();
        #[cfg(feature = "orchard")]
        self.ironwood.flush();
    }

    #[tracing::instrument(skip_all, fields(height = block.height))]
    pub(crate) fn add_block<P>(&mut self, params: &P, block: CompactBlock) -> Result<(), ScanError>
    where
        P: consensus::Parameters + Send + 'static,
        IvkTag: Copy + Send + 'static,
    {
        let block_hash = block.hash();
        let block_height = block.height();
        let zip212_enforcement = zip212_enforcement(params, block_height);

        for tx in block.vtx.into_iter() {
            let txid = tx.txid();
            // A filtered sandblast transaction still has its note commitments applied
            // later, when the block is scanned. Only trial decryption is skipped.
            if self.spam_filter.is_some_and(|filter| {
                filter.skips_trial_decryption(
                    params,
                    block_height,
                    compact_tx_shielded_outputs(&tx),
                )
            }) {
                continue;
            }

            self.sapling.add_outputs(
                block_hash,
                txid,
                |_| SaplingDomain::new(zip212_enforcement),
                tx.outputs
                    .iter()
                    .enumerate()
                    .map(|(i, output)| {
                        CompactOutputDescription::try_from(output).map_err(|_| {
                            ScanError::EncodingInvalid {
                                at_height: block_height,
                                txid,
                                pool_type: ShieldedPool::Sapling,
                                index: i,
                            }
                        })
                    })
                    .collect::<Result<Vec<_>, ScanError>>()?,
            );

            #[cfg(feature = "orchard")]
            self.orchard.add_outputs(
                block_hash,
                txid,
                OrchardDomain::for_compact_action,
                tx.actions
                    .iter()
                    .enumerate()
                    .map(|(i, action)| {
                        CompactAction::try_from(action).map_err(|_| ScanError::EncodingInvalid {
                            at_height: block_height,
                            txid,
                            pool_type: ShieldedPool::Orchard,
                            index: i,
                        })
                    })
                    .collect::<Result<Vec<_>, ScanError>>()?,
            );

            #[cfg(feature = "orchard")]
            self.ironwood.add_outputs(
                block_hash,
                txid,
                IronwoodDomain::for_compact_action,
                tx.ironwood_actions
                    .iter()
                    .enumerate()
                    .map(|(i, action)| {
                        CompactAction::try_from(action).map_err(|_| ScanError::EncodingInvalid {
                            at_height: block_height,
                            txid,
                            pool_type: ShieldedPool::Ironwood,
                            index: i,
                        })
                    })
                    .collect::<Result<Vec<_>, ScanError>>()?,
            );
        }

        Ok(())
    }
}

#[tracing::instrument(skip_all, fields(height = block.height))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_block_with_runners<P, AccountId, IvkTag, TS, TO, TI, E>(
    params: &P,
    block: CompactBlock,
    scanning_keys: &ScanningKeys<AccountId, IvkTag>,
    spend_ids: &SpendIdentifiers<AccountId>,
    prior_block_metadata: Option<&BlockMetadata>,
    mut batch_runners: Option<&mut BatchRunners<IvkTag, TS, TO, TI>>,
    options: &ScanOptions,
    #[cfg(feature = "transparent-inputs")] find_account_for_address: impl Fn(
        &TransparentAddress,
    ) -> Result<
        Option<(AccountId, Option<TransparentKeyScope>)>,
        E,
    >,
) -> Result<ScannedBlock<AccountId>, ScanBlockError<E>>
where
    P: consensus::Parameters + Send + 'static,
    AccountId: Default + Eq + Hash + ConditionallySelectable + Send + Sync + 'static,
    IvkTag: Copy + std::hash::Hash + Eq + Send + 'static,
    TS: SaplingTasks<IvkTag> + Sync,
    TO: OrchardTasks<IvkTag> + Sync,
    TI: IronwoodTasks<IvkTag> + Sync,
{
    fn check_hash_continuity(
        block: &CompactBlock,
        prior_block_metadata: Option<&BlockMetadata>,
    ) -> Option<ScanError> {
        if let Some(prev) = prior_block_metadata {
            if block.height() != prev.block_height() + 1 {
                debug!(
                    "Block height discontinuity at {:?}, previous was {:?} ",
                    block.height(),
                    prev.block_height()
                );
                return Some(ScanError::BlockHeightDiscontinuity {
                    prev_height: prev.block_height(),
                    new_height: block.height(),
                });
            }

            if block.prev_hash() != prev.block_hash() {
                debug!("Block hash discontinuity at {:?}", block.height());
                return Some(ScanError::PrevHashMismatch {
                    at_height: block.height(),
                });
            }
        }

        None
    }

    if let Some(scan_error) = check_hash_continuity(&block, prior_block_metadata) {
        return Err(scan_error.into());
    }

    trace!("Block continuity okay at {:?}", block.height());

    let cur_height = block.height();
    let cur_hash = block.hash();
    let zip212_enforcement = zip212_enforcement(params, cur_height);

    let mut pos_tracker = PositionTracker::for_compact_block(params, &block, prior_block_metadata)?;

    let mut wtxs: Vec<WalletTx<AccountId>> = vec![];

    let mut sapling_nullifier_map = Vec::with_capacity(block.vtx.len());
    let mut sapling_note_commitments: Vec<(sapling::Node, Retention<BlockHeight>)> = vec![];

    #[cfg(feature = "orchard")]
    let mut orchard_nullifier_map = Vec::with_capacity(block.vtx.len());
    #[cfg(feature = "orchard")]
    let mut orchard_note_commitments: Vec<(MerkleHashOrchard, Retention<BlockHeight>)> = vec![];

    #[cfg(feature = "orchard")]
    let mut ironwood_nullifier_map = Vec::with_capacity(block.vtx.len());
    #[cfg(feature = "orchard")]
    let mut ironwood_note_commitments: Vec<(MerkleHashOrchard, Retention<BlockHeight>)> = vec![];

    #[cfg(feature = "transparent-inputs")]
    let mut transparent_spend_map = Vec::with_capacity(block.vtx.len());

    for tx in block.vtx.into_iter() {
        let txid = tx.txid();
        let tx_index =
            TxIndex::try_from(tx.index).expect("Cannot fit more than 2^16 transactions in a block");
        // Commitments and nullifiers below still run. Only the trial-decryption
        // closures observe this flag.
        let skip_trial_decryption = options.spam_filter.is_some_and(|filter| {
            filter.skips_trial_decryption(params, cur_height, compact_tx_shielded_outputs(&tx))
        });

        // A compact spend carries its nullifier as raw bytes; validate them up front so that a
        // malformed (wrong-length) nullifier from an untrusted server yields a handleable
        // `ScanError` rather than panicking the scanner.
        let sapling_spend_nfs = tx
            .spends
            .iter()
            .enumerate()
            .map(|(index, spend)| {
                spend.nf().map_err(|_| ScanError::EncodingInvalid {
                    at_height: cur_height,
                    txid,
                    pool_type: ShieldedPool::Sapling,
                    index,
                })
            })
            .collect::<Result<Vec<_>, ScanError>>()?;
        let (sapling_spends, sapling_unlinked_nullifiers) = find_spent(
            &sapling_spend_nfs,
            spend_ids.shielded().sapling(),
            |nf| *nf,
            WalletSpend::from_parts,
        );

        sapling_nullifier_map.push((tx_index, txid, sapling_unlinked_nullifiers));

        #[cfg(feature = "orchard")]
        let orchard_spends = {
            let orchard_spend_nfs = tx
                .actions
                .iter()
                .enumerate()
                .map(|(index, spend)| {
                    spend.nf().map_err(|_| ScanError::EncodingInvalid {
                        at_height: cur_height,
                        txid,
                        pool_type: ShieldedPool::Orchard,
                        index,
                    })
                })
                .collect::<Result<Vec<_>, ScanError>>()?;
            let (orchard_spends, orchard_unlinked_nullifiers) = find_spent(
                &orchard_spend_nfs,
                spend_ids.shielded().orchard(),
                |nf| *nf,
                WalletSpend::from_parts,
            );
            orchard_nullifier_map.push((tx_index, txid, orchard_unlinked_nullifiers));
            orchard_spends
        };

        #[cfg(feature = "orchard")]
        let ironwood_spends = {
            let ironwood_spend_nfs = tx
                .ironwood_actions
                .iter()
                .enumerate()
                .map(|(index, spend)| {
                    spend.nf().map_err(|_| ScanError::EncodingInvalid {
                        at_height: cur_height,
                        txid,
                        pool_type: ShieldedPool::Ironwood,
                        index,
                    })
                })
                .collect::<Result<Vec<_>, ScanError>>()?;
            let (ironwood_spends, ironwood_unlinked_nullifiers) = find_spent(
                &ironwood_spend_nfs,
                spend_ids.shielded().ironwood(),
                |nf| *nf,
                WalletSpend::from_parts,
            );
            ironwood_nullifier_map.push((tx_index, txid, ironwood_unlinked_nullifiers));
            ironwood_spends
        };

        // Detect spends of transparent outputs the wallet is tracking. A compact transaction
        // omits the coinbase transaction's single null-outpoint input, so every `vin` entry
        // present here refers to a real prior output.
        #[cfg(feature = "transparent-inputs")]
        let (transparent_spends, unlinked_prevouts) = {
            let prevouts = tx
                .vin
                .iter()
                .enumerate()
                .map(|(index, txin)| {
                    txin.prevout()
                        .map_err(|_| ScanError::TransparentPrevoutInvalid {
                            at_height: cur_height,
                            txid,
                            index,
                        })
                })
                .collect::<Result<Vec<_>, ScanError>>()?;

            find_transparent_spends(prevouts, spend_ids.transparent())
        };

        #[cfg(feature = "transparent-inputs")]
        transparent_spend_map.push((tx_index, txid, unlinked_prevouts));

        // Collect the set of accounts that were spent from in this transaction
        let spent_from_accounts = sapling_spends.iter().map(|spend| spend.account_id());
        #[cfg(feature = "transparent-inputs")]
        let spent_from_accounts =
            spent_from_accounts.chain(transparent_spends.iter().map(|spend| spend.account_id()));
        #[cfg(feature = "orchard")]
        let spent_from_accounts =
            spent_from_accounts.chain(orchard_spends.iter().map(|spend| spend.account_id()));
        #[cfg(feature = "orchard")]
        let spent_from_accounts =
            spent_from_accounts.chain(ironwood_spends.iter().map(|spend| spend.account_id()));
        let spent_from_accounts = spent_from_accounts.copied().collect::<HashSet<_>>();

        let (sapling_outputs, mut sapling_nc) = find_received(
            cur_height,
            pos_tracker.compact_tx_contains_last_sapling_outputs_in_block(&tx),
            txid,
            |output_idx| pos_tracker.sapling_note_position(output_idx),
            &scanning_keys.sapling,
            &spent_from_accounts,
            &tx.outputs
                .iter()
                .enumerate()
                .map(|(i, output)| {
                    Ok((
                        SaplingDomain::new(zip212_enforcement),
                        CompactOutputDescription::try_from(output).map_err(|_| {
                            ScanError::EncodingInvalid {
                                at_height: cur_height,
                                txid,
                                pool_type: ShieldedPool::Sapling,
                                index: i,
                            }
                        })?,
                    ))
                })
                .collect::<Result<Vec<_>, ScanError>>()?,
            batch_runners
                .as_mut()
                .map(|runners| |txid| runners.sapling.collect_results(cur_hash, txid)),
            |ivks, outputs| {
                if skip_trial_decryption {
                    return vec![None; outputs.len()];
                }
                parallel_try_compact_note_decryption(ivks, outputs)
                    .into_iter()
                    .map(|opt| opt.map(|((note, recipient), i)| ((note, recipient, ()), i)))
                    .collect()
            },
            |output| sapling::Node::from_cmu(&output.cmu),
            |note| note,
        );
        sapling_note_commitments.append(&mut sapling_nc);
        let has_sapling = !(sapling_spends.is_empty() && sapling_outputs.is_empty());

        #[cfg(feature = "orchard")]
        let (orchard_outputs, mut orchard_nc) = find_received(
            cur_height,
            pos_tracker.compact_tx_contains_last_orchard_actions_in_block(&tx),
            txid,
            |output_idx| pos_tracker.orchard_note_position(output_idx),
            &scanning_keys.orchard,
            &spent_from_accounts,
            &tx.actions
                .iter()
                .enumerate()
                .map(|(i, action)| {
                    let action = CompactAction::try_from(action).map_err(|_| {
                        ScanError::EncodingInvalid {
                            at_height: cur_height,
                            txid,
                            pool_type: ShieldedPool::Orchard,
                            index: i,
                        }
                    })?;
                    Ok((OrchardDomain::for_compact_action(&action), action))
                })
                .collect::<Result<Vec<_>, ScanError>>()?,
            batch_runners
                .as_mut()
                .map(|runners| |txid| runners.orchard.collect_results(cur_hash, txid)),
            |ivks, outputs| {
                if skip_trial_decryption {
                    return vec![None; outputs.len()];
                }
                parallel_try_compact_note_decryption(ivks, outputs)
                    .into_iter()
                    .map(|opt| opt.map(|((note, recipient), i)| ((note, recipient, ()), i)))
                    .collect()
            },
            |output| MerkleHashOrchard::from_cmx(&output.cmx()),
            |note| (note, orchard::ValuePool::Orchard),
        );
        #[cfg(feature = "orchard")]
        orchard_note_commitments.append(&mut orchard_nc);

        #[cfg(feature = "orchard")]
        let (ironwood_outputs, mut ironwood_nc) = find_received(
            cur_height,
            pos_tracker.compact_tx_contains_last_ironwood_actions_in_block(&tx),
            txid,
            |output_idx| pos_tracker.ironwood_note_position(output_idx),
            &scanning_keys.ironwood,
            &spent_from_accounts,
            &tx.ironwood_actions
                .iter()
                .enumerate()
                .map(|(i, action)| {
                    let action = CompactAction::try_from(action).map_err(|_| {
                        ScanError::EncodingInvalid {
                            at_height: cur_height,
                            txid,
                            pool_type: ShieldedPool::Ironwood,
                            index: i,
                        }
                    })?;
                    Ok((IronwoodDomain::for_compact_action(&action), action))
                })
                .collect::<Result<Vec<_>, ScanError>>()?,
            batch_runners
                .as_mut()
                .map(|runners| |txid| runners.ironwood.collect_results(cur_hash, txid)),
            |ivks, outputs| {
                if skip_trial_decryption {
                    return vec![None; outputs.len()];
                }
                parallel_try_compact_note_decryption(ivks, outputs)
                    .into_iter()
                    .map(|opt| opt.map(|((note, recipient), i)| ((note, recipient, ()), i)))
                    .collect()
            },
            |output| MerkleHashOrchard::from_cmx(&output.cmx()),
            |note| (note, orchard::ValuePool::Ironwood),
        );
        #[cfg(feature = "orchard")]
        ironwood_note_commitments.append(&mut ironwood_nc);

        // Detect transparent outputs of this transaction that pay a wallet account. An output
        // whose script does not describe a supported address, or whose value is not a valid
        // amount, cannot be one the wallet controls, so it is skipped rather than treated as a
        // scan failure; a malformed prevout above is not, because there the wallet would be
        // unable to tell whether its own funds were being spent.
        //
        // Every output that names an address is also recorded as an involvement observation,
        // whether or not the wallet controls the address: a transaction that pays the wallet
        // may pay a second address the wallet learns to control only later, and the record is
        // what makes that recognizable then. The observations are attached to the transaction
        // only if it turns out to involve the wallet, below.
        #[cfg(feature = "transparent-inputs")]
        let (transparent_outputs, transparent_address_observations) = {
            let mut detected = vec![];
            let mut observations = vec![];
            for (output_index, vout) in tx.vout.iter().enumerate() {
                let output_index =
                    u32::try_from(output_index).expect("a transaction has fewer than 2^32 outputs");

                let Ok(txout) = vout.to_txout() else {
                    warn!(
                        "Ignoring transparent output {output_index} of transaction {txid}: value is not a valid amount of zatoshis"
                    );
                    continue;
                };

                let Some(address) = txout
                    .script_kind()
                    .as_ref()
                    .and_then(TransparentAddress::from_script_kind)
                else {
                    continue;
                };

                observations.push(TransparentAddressObservation::output(
                    output_index,
                    address,
                    txout.value(),
                ));

                if let Some((account_id, key_scope)) =
                    find_account_for_address(&address).map_err(ScanBlockError::AddressLookup)?
                {
                    detected.push(
                        WalletTransparentOutput::from_parts(
                            OutPoint::new(txid.into(), output_index),
                            txout,
                            Some(cur_height),
                            Some(account_id),
                            key_scope,
                            None,
                        )
                        .expect("recipient address extraction previously checked"),
                    );
                }
            }
            (detected, observations)
        };

        #[cfg(feature = "transparent-inputs")]
        let has_transparent = !(transparent_spends.is_empty() && transparent_outputs.is_empty());
        #[cfg(not(feature = "transparent-inputs"))]
        let has_transparent = false;

        #[cfg(feature = "orchard")]
        let has_orchard = !(orchard_spends.is_empty() && orchard_outputs.is_empty());
        #[cfg(not(feature = "orchard"))]
        let has_orchard = false;

        #[cfg(feature = "orchard")]
        let has_ironwood = !(ironwood_spends.is_empty() && ironwood_outputs.is_empty());
        #[cfg(not(feature = "orchard"))]
        let has_ironwood = false;

        if has_transparent || has_sapling || has_orchard || has_ironwood {
            wtxs.push(WalletTx::new(
                txid,
                tx_index,
                #[cfg(feature = "transparent-inputs")]
                transparent_spends,
                #[cfg(not(feature = "transparent-inputs"))]
                vec![],
                #[cfg(feature = "transparent-inputs")]
                transparent_outputs,
                #[cfg(not(feature = "transparent-inputs"))]
                vec![],
                #[cfg(feature = "transparent-inputs")]
                transparent_address_observations,
                sapling_spends,
                sapling_outputs,
                #[cfg(feature = "orchard")]
                orchard_spends,
                #[cfg(feature = "orchard")]
                orchard_outputs,
                #[cfg(feature = "orchard")]
                ironwood_spends,
                #[cfg(feature = "orchard")]
                ironwood_outputs,
            ));
        }

        pos_tracker.increment_over_compact_tx(&tx);
    }

    pos_tracker.check_end_of_compact_block_consistency(cur_height, block.chain_metadata)?;

    Ok(ScannedBlock::from_parts(
        cur_height,
        cur_hash,
        block.time,
        wtxs,
        ScannedBundles::new(
            pos_tracker.sapling_final_tree_size,
            sapling_note_commitments,
            sapling_nullifier_map,
        ),
        #[cfg(feature = "orchard")]
        ScannedBundles::new(
            pos_tracker.orchard_final_tree_size,
            orchard_note_commitments,
            orchard_nullifier_map,
        ),
        #[cfg(feature = "orchard")]
        ScannedBundles::new(
            pos_tracker.ironwood_final_tree_size,
            ironwood_note_commitments,
            ironwood_nullifier_map,
        ),
        #[cfg(feature = "transparent-inputs")]
        transparent_spend_map,
    ))
}

impl PositionTracker {
    fn for_compact_block<P>(
        params: &P,
        block: &CompactBlock,
        prior_block_metadata: Option<&BlockMetadata>,
    ) -> Result<Self, ScanError>
    where
        P: consensus::Parameters,
    {
        /// Returns the size of the given shielded protocol's note commitment tree before and
        /// after the application of the given block.
        #[allow(clippy::too_many_arguments)]
        fn tree_sizes_around<P>(
            params: &P,
            block: &CompactBlock,
            prior_block_metadata: Option<&BlockMetadata>,
            protocol: ShieldedPool,
            activation_nu: NetworkUpgrade,
            prior_tree_size: impl Fn(&BlockMetadata) -> Option<u32>,
            tx_output_count: impl Fn(&CompactTx) -> usize,
            final_tree_size: impl Fn(&ChainMetadata) -> u32,
        ) -> Result<(u32, u32), ScanError>
        where
            P: consensus::Parameters,
        {
            let at_height = block.height();

            let start_tree_size = prior_block_metadata.and_then(prior_tree_size).map_or_else(
                || {
                    block.chain_metadata.as_ref().map_or_else(
                        || {
                            // If we're below the protocol's activation height, or it is
                            // not set, the tree size is zero.
                            params.activation_height(activation_nu).map_or(
                                Ok(0),
                                |activation_height| {
                                    if at_height < activation_height {
                                        Ok(0)
                                    } else {
                                        Err(ScanError::TreeSizeUnknown {
                                            protocol,
                                            at_height,
                                        })
                                    }
                                },
                            )
                        },
                        |m| {
                            let output_count: u32 = block
                                .vtx
                                .iter()
                                .map(&tx_output_count)
                                .sum::<usize>()
                                .try_into()
                                .expect("Shielded output count cannot exceed a u32");

                            // The default for `final_tree_size(m)` is zero, so we need to
                            // check that the subtraction will not underflow; if it would
                            // do so, we were given invalid chain metadata for a block
                            // with outputs in this shielded protocol.
                            final_tree_size(m).checked_sub(output_count).ok_or(
                                ScanError::TreeSizeInvalid {
                                    protocol,
                                    at_height,
                                },
                            )
                        },
                    )
                },
                Ok,
            )?;

            // We pre-compute the end tree size here so we can determine when we reach the
            // last transaction in the block that adds notes to the tree. This enables us
            // to correctly set the tree checkpoint in `find_received`.
            let end_tree_size = start_tree_size
                + block
                    .vtx
                    .iter()
                    .map(tx_output_count)
                    .map(|tx_outputs| u32::try_from(tx_outputs).unwrap())
                    .sum::<u32>();

            Ok((start_tree_size, end_tree_size))
        }

        let (sapling_prior_tree_size, sapling_final_tree_size) = tree_sizes_around(
            params,
            block,
            prior_block_metadata,
            ShieldedPool::Sapling,
            NetworkUpgrade::Sapling,
            |m| m.sapling_tree_size(),
            |tx| tx.outputs.len(),
            |m| m.sapling_commitment_tree_size,
        )?;

        #[cfg(feature = "orchard")]
        let (orchard_prior_tree_size, orchard_final_tree_size) = tree_sizes_around(
            params,
            block,
            prior_block_metadata,
            ShieldedPool::Orchard,
            NetworkUpgrade::Nu5,
            |m| m.orchard_tree_size(),
            |tx| tx.actions.len(),
            |m| m.orchard_commitment_tree_size,
        )?;

        #[cfg(feature = "orchard")]
        let (ironwood_prior_tree_size, ironwood_final_tree_size) = tree_sizes_around(
            params,
            block,
            prior_block_metadata,
            ShieldedPool::Ironwood,
            NetworkUpgrade::Nu6_3,
            |m| m.ironwood_tree_size(),
            |tx| tx.ironwood_actions.len(),
            |m| m.ironwood_commitment_tree_size,
        )?;

        Ok(Self {
            sapling_tree_position: sapling_prior_tree_size,
            sapling_final_tree_size,
            #[cfg(feature = "orchard")]
            orchard_tree_position: orchard_prior_tree_size,
            #[cfg(feature = "orchard")]
            orchard_final_tree_size,
            #[cfg(feature = "orchard")]
            ironwood_tree_position: ironwood_prior_tree_size,
            #[cfg(feature = "orchard")]
            ironwood_final_tree_size,
        })
    }

    fn compact_tx_contains_last_sapling_outputs_in_block(&self, tx: &CompactTx) -> bool {
        self.sapling_tree_position
            + u32::try_from(tx.outputs.len()).expect("Sapling output count cannot exceed a u32")
            == self.sapling_final_tree_size
    }

    #[cfg(feature = "orchard")]
    fn compact_tx_contains_last_orchard_actions_in_block(&self, tx: &CompactTx) -> bool {
        self.orchard_tree_position
            + u32::try_from(tx.actions.len()).expect("Orchard action count cannot exceed a u32")
            == self.orchard_final_tree_size
    }

    #[cfg(feature = "orchard")]
    fn compact_tx_contains_last_ironwood_actions_in_block(&self, tx: &CompactTx) -> bool {
        self.ironwood_tree_position
            + u32::try_from(tx.ironwood_actions.len())
                .expect("Ironwood action count cannot exceed a u32")
            == self.ironwood_final_tree_size
    }

    fn increment_over_compact_tx(&mut self, tx: &CompactTx) {
        self.sapling_tree_position +=
            u32::try_from(tx.outputs.len()).expect("Sapling output count cannot exceed a u32");
        #[cfg(feature = "orchard")]
        {
            self.orchard_tree_position +=
                u32::try_from(tx.actions.len()).expect("Orchard action count cannot exceed a u32");
            self.ironwood_tree_position += u32::try_from(tx.ironwood_actions.len())
                .expect("Ironwood action count cannot exceed a u32");
        }
    }

    fn check_end_of_compact_block_consistency(
        &self,
        at_height: BlockHeight,
        chain_metadata: Option<ChainMetadata>,
    ) -> Result<(), ScanError> {
        // It is a programming error to construct `PositionTracker` from a `CompactBlock`
        // and then not call `PositionTracker::increment_over_tx` on every transaction
        // within the block.
        assert_eq!(self.sapling_tree_position, self.sapling_final_tree_size);
        #[cfg(feature = "orchard")]
        assert_eq!(self.orchard_tree_position, self.orchard_final_tree_size);
        #[cfg(feature = "orchard")]
        assert_eq!(self.ironwood_tree_position, self.ironwood_final_tree_size);

        let Some(chain_meta) = chain_metadata else {
            return Ok(());
        };

        if chain_meta.sapling_commitment_tree_size != self.sapling_tree_position {
            return Err(ScanError::TreeSizeMismatch {
                protocol: ShieldedPool::Sapling,
                at_height,
                given: chain_meta.sapling_commitment_tree_size,
                computed: self.sapling_tree_position,
            });
        }

        #[cfg(feature = "orchard")]
        if chain_meta.orchard_commitment_tree_size != self.orchard_tree_position {
            return Err(ScanError::TreeSizeMismatch {
                protocol: ShieldedPool::Orchard,
                at_height,
                given: chain_meta.orchard_commitment_tree_size,
                computed: self.orchard_tree_position,
            });
        }

        #[cfg(feature = "orchard")]
        if chain_meta.ironwood_commitment_tree_size != self.ironwood_tree_position {
            return Err(ScanError::TreeSizeMismatch {
                protocol: ShieldedPool::Ironwood,
                at_height,
                given: chain_meta.ironwood_commitment_tree_size,
                computed: self.ironwood_tree_position,
            });
        }

        Ok(())
    }
}

/// Trial-decrypts every shielded output in a compact block.
///
/// This is only the trial-decryption phase of [`crate::scanning::scan_block`]: nullifier
/// matching, note-commitment tree updates, and transparent address lookups are not
/// performed. Both routines decrypt with the same parallel batch helper and the same
/// note-encryption domains, so a benchmark can divide the time spent here by the time
/// spent in [`crate::scanning::scan_block`] to measure the fraction of a scan that is
/// trial decryption. A batch large enough to occupy more than one core is split across
/// the rayon pool when this is called from outside that pool.
///
/// Incoming viewing keys are prepared once per transaction, matching the inline compact
/// scan path.
///
/// Returns the number of outputs that decrypted under at least one scanning key.
pub fn trial_decrypt_compact_block<P, AccountId, IvkTag>(
    params: &P,
    block: &CompactBlock,
    scanning_keys: &ScanningKeys<AccountId, IvkTag>,
) -> Result<usize, ScanError>
where
    P: consensus::Parameters,
    IvkTag: Clone,
{
    trial_decrypt_compact_block_with_options(params, block, scanning_keys, &ScanOptions::default())
}

/// Trial-decrypts a compact block, honoring [`ScanOptions`].
///
/// [`trial_decrypt_compact_block`] is this function with [`ScanOptions::default`].
pub fn trial_decrypt_compact_block_with_options<P, AccountId, IvkTag>(
    params: &P,
    block: &CompactBlock,
    scanning_keys: &ScanningKeys<AccountId, IvkTag>,
    options: &ScanOptions,
) -> Result<usize, ScanError>
where
    P: consensus::Parameters,
    IvkTag: Clone,
{
    let height = block.height();
    let zip212 = zip212_enforcement(params, height);
    let mut decrypted = 0usize;

    for tx in &block.vtx {
        let txid = tx.txid();
        if options.spam_filter.is_some_and(|filter| {
            filter.skips_trial_decryption(params, height, compact_tx_shielded_outputs(tx))
        }) {
            continue;
        }

        let sapling_ivks: Vec<_> = scanning_keys
            .sapling()
            .values()
            .map(|key| key.prepare())
            .collect();
        let sapling_outputs = tx
            .outputs
            .iter()
            .enumerate()
            .map(|(index, output)| {
                CompactOutputDescription::try_from(output)
                    .map(|parsed| (SaplingDomain::new(zip212), parsed))
                    .map_err(|_| ScanError::EncodingInvalid {
                        at_height: height,
                        txid,
                        pool_type: ShieldedPool::Sapling,
                        index,
                    })
            })
            .collect::<Result<Vec<_>, ScanError>>()?;
        decrypted += parallel_try_compact_note_decryption(&sapling_ivks, &sapling_outputs)
            .into_iter()
            .flatten()
            .count();

        #[cfg(feature = "orchard")]
        {
            let orchard_ivks: Vec<_> = scanning_keys
                .orchard()
                .values()
                .map(|key| key.prepare())
                .collect();
            let orchard_outputs = tx
                .actions
                .iter()
                .enumerate()
                .map(|(index, action)| {
                    let action = CompactAction::try_from(action).map_err(|_| {
                        ScanError::EncodingInvalid {
                            at_height: height,
                            txid,
                            pool_type: ShieldedPool::Orchard,
                            index,
                        }
                    })?;
                    Ok((OrchardDomain::for_compact_action(&action), action))
                })
                .collect::<Result<Vec<_>, ScanError>>()?;
            decrypted += parallel_try_compact_note_decryption(&orchard_ivks, &orchard_outputs)
                .into_iter()
                .flatten()
                .count();

            let ironwood_ivks: Vec<_> = scanning_keys
                .ironwood()
                .values()
                .map(|key| key.prepare())
                .collect();
            let ironwood_outputs = tx
                .ironwood_actions
                .iter()
                .enumerate()
                .map(|(index, action)| {
                    let action = CompactAction::try_from(action).map_err(|_| {
                        ScanError::EncodingInvalid {
                            at_height: height,
                            txid,
                            pool_type: ShieldedPool::Ironwood,
                            index,
                        }
                    })?;
                    Ok((IronwoodDomain::for_compact_action(&action), action))
                })
                .collect::<Result<Vec<_>, ScanError>>()?;
            decrypted += parallel_try_compact_note_decryption(&ironwood_ivks, &ironwood_outputs)
                .into_iter()
                .flatten()
                .count();
        }
    }

    Ok(decrypted)
}

#[cfg(test)]
mod tests {

    use std::convert::Infallible;

    #[cfg(feature = "transparent-inputs")]
    use std::collections::HashMap;

    #[cfg(feature = "orchard")]
    use {
        super::{ScanBlockError, ScanError},
        crate::proto::compact_formats::{
            ChainMetadata, CompactBlock, CompactOrchardAction, CompactTx,
        },
        orchard::{
            keys::Scope,
            note::{ExtractedNoteCommitment, Note, NoteVersion, RandomSeed, Rho},
            note_encryption::{
                IronwoodDomain, IronwoodNoteEncryption, OrchardDomain, OrchardNoteEncryption,
            },
            value::NoteValue,
        },
        pasta_curves::{
            group::ff::{Field, PrimeField},
            pallas,
        },
        proptest::prelude::*,
        rand::rngs::SysRng,
        rand_core::{Rng, UnwrapErr},
        zcash_note_encryption::Domain,
        zcash_protocol::ShieldedPool,
    };

    use incrementalmerkletree::{Marking, Position, Retention};
    use sapling::Nullifier;
    use zcash_keys::keys::UnifiedSpendingKey;
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::{
        consensus::{BlockHeight, Network},
        value::Zatoshis,
    };
    use zip32::AccountId;

    use super::{BatchRunners, ScanOptions, scan_block_with_runners};
    use crate::{
        data_api::BlockMetadata,
        scanning::{
            Nullifiers, ScanningKeys, SpendIdentifiers, scan_block, testing::fake_compact_block,
        },
    };

    #[test]
    fn scan_block_with_my_tx() {
        fn go(scan_multithreaded: bool) {
            let network = Network::TestNetwork;
            let account = AccountId::ZERO;
            let usk =
                UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
            let ufvk = usk.to_unified_full_viewing_key();
            let sapling_dfvk = ufvk.sapling().expect("Sapling key is present").clone();
            let scanning_keys = ScanningKeys::from_account_ufvks([(account, ufvk)]);

            let cb = fake_compact_block(
                1u32.into(),
                BlockHash([0; 32]),
                Nullifier([0; 32]),
                &sapling_dfvk,
                Zatoshis::const_from_u64(5),
                false,
                None,
            );
            assert_eq!(cb.vtx.len(), 2);

            let mut batch_runners = if scan_multithreaded {
                let mut runners = BatchRunners::<_, (), (), ()>::for_keys(10, &scanning_keys);
                runners
                    .add_block(&Network::TestNetwork, cb.clone())
                    .unwrap();
                runners.flush();

                Some(runners)
            } else {
                None
            };

            let scanned_block = scan_block_with_runners::<_, _, _, _, _, _, Infallible>(
                &network,
                cb,
                &scanning_keys,
                &SpendIdentifiers::empty(),
                Some(&BlockMetadata::from_parts(
                    BlockHeight::from(0),
                    BlockHash([0u8; 32]),
                    Some(0),
                    #[cfg(feature = "orchard")]
                    Some(0),
                    #[cfg(feature = "orchard")]
                    Some(0),
                )),
                batch_runners.as_mut(),
                &ScanOptions::default(),
                #[cfg(feature = "transparent-inputs")]
                |_addr| Ok::<_, Infallible>(None),
            )
            .unwrap();
            let txs = scanned_block.transactions();
            assert_eq!(txs.len(), 1);

            let tx = &txs[0];
            assert_eq!(tx.block_index(), 1.into());
            assert_eq!(tx.sapling_spends().len(), 0);
            assert_eq!(tx.sapling_outputs().len(), 1);
            assert_eq!(tx.sapling_outputs()[0].index(), 0);
            assert_eq!(tx.sapling_outputs()[0].account_id(), &account);
            assert_eq!(tx.sapling_outputs()[0].note().value().inner(), 5);
            assert_eq!(
                tx.sapling_outputs()[0].note_commitment_tree_position(),
                Position::from(1)
            );

            assert_eq!(scanned_block.sapling().final_tree_size(), 2);
            assert_eq!(
                scanned_block
                    .sapling()
                    .commitments()
                    .iter()
                    .map(|(_, retention)| *retention)
                    .collect::<Vec<_>>(),
                vec![
                    Retention::Ephemeral,
                    Retention::Checkpoint {
                        id: scanned_block.height(),
                        marking: Marking::Marked
                    }
                ]
            );
        }

        go(false);
        go(true);
    }

    #[test]
    fn trial_decrypt_finds_the_same_notes_as_scan_block() {
        let network = Network::TestNetwork;
        let account = AccountId::ZERO;
        let usk = UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
        let ufvk = usk.to_unified_full_viewing_key();
        let sapling_dfvk = ufvk.sapling().expect("Sapling key is present").clone();
        let scanning_keys = ScanningKeys::from_account_ufvks([(account, ufvk)]);

        let cb = fake_compact_block(
            1u32.into(),
            BlockHash([0; 32]),
            Nullifier([0; 32]),
            &sapling_dfvk,
            Zatoshis::const_from_u64(5),
            false,
            None,
        );

        let decrypted = super::trial_decrypt_compact_block(&network, &cb, &scanning_keys).unwrap();

        let scanned = scan_block::<_, _, _, Infallible>(
            &network,
            cb,
            &scanning_keys,
            &SpendIdentifiers::empty(),
            Some(&BlockMetadata::from_parts(
                BlockHeight::from(0),
                BlockHash([0u8; 32]),
                Some(0),
                #[cfg(feature = "orchard")]
                Some(0),
                #[cfg(feature = "orchard")]
                Some(0),
            )),
            #[cfg(feature = "transparent-inputs")]
            |_addr| Ok::<_, Infallible>(None),
        )
        .unwrap();

        let mut found = 0usize;
        for tx in scanned.transactions() {
            found += tx.sapling_outputs().len();
            #[cfg(feature = "orchard")]
            {
                found += tx.orchard_outputs().len();
                found += tx.ironwood_outputs().len();
            }
        }
        assert_eq!(decrypted, found);
        assert_eq!(decrypted, 1);
    }

    /// One owned Orchard or Ironwood note must be found by both trial decryption and
    /// `scan_block`. Sapling is covered by [`trial_decrypt_finds_the_same_notes_as_scan_block`].
    #[cfg(feature = "orchard")]
    fn assert_owned_note_matches_scan(pool: ShieldedPool) {
        let network = Network::TestNetwork;
        let account = AccountId::ZERO;
        let usk = UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
        let ufvk = usk.to_unified_full_viewing_key();
        let orchard_fvk = ufvk.orchard().expect("Orchard key is present").clone();
        let scanning_keys = ScanningKeys::from_account_ufvks([(account, ufvk)]);

        let mut rng = UnwrapErr(SysRng);
        let recipient = orchard_fvk.address_at(0u32, Scope::External);
        let nf_old =
            orchard::note::Nullifier::from_bytes(&pallas::Base::random(&mut rng).to_repr())
                .unwrap();
        let rho = Rho::from_bytes(&nf_old.to_bytes()).unwrap();
        let rseed = loop {
            let mut bytes = [0u8; 32];
            rng.fill_bytes(&mut bytes);
            if let Some(rseed) = Option::from(RandomSeed::from_bytes(bytes, &rho)) {
                break rseed;
            }
        };
        let version = match pool {
            ShieldedPool::Orchard => NoteVersion::V2,
            ShieldedPool::Ironwood => NoteVersion::V3,
            ShieldedPool::Sapling => panic!("Sapling has its own equivalence test"),
        };
        let note =
            Note::from_parts(recipient, NoteValue::from_raw(5), rho, rseed, version).unwrap();
        let ovk = Some(orchard_fvk.to_ovk(Scope::External));
        let action = match pool {
            ShieldedPool::Orchard => {
                let encryptor = OrchardNoteEncryption::new(ovk, note, [0u8; 512]);
                let cmx = ExtractedNoteCommitment::from(note.commitment());
                let enc_ciphertext = encryptor.encrypt_note_plaintext();
                CompactOrchardAction {
                    nullifier: nf_old.to_bytes().to_vec(),
                    cmx: cmx.to_bytes().to_vec(),
                    ephemeral_key: OrchardDomain::epk_bytes(encryptor.epk()).0.to_vec(),
                    ciphertext: enc_ciphertext.0[..orchard::note_encryption::COMPACT_NOTE_SIZE]
                        .to_vec(),
                }
            }
            ShieldedPool::Ironwood => {
                let encryptor = IronwoodNoteEncryption::new(ovk, note, [0u8; 512]);
                let cmx = ExtractedNoteCommitment::from(note.commitment());
                let enc_ciphertext = encryptor.encrypt_note_plaintext();
                CompactOrchardAction {
                    nullifier: nf_old.to_bytes().to_vec(),
                    cmx: cmx.to_bytes().to_vec(),
                    ephemeral_key: IronwoodDomain::epk_bytes(encryptor.epk()).0.to_vec(),
                    ciphertext: enc_ciphertext.0[..orchard::note_encryption::COMPACT_NOTE_SIZE]
                        .to_vec(),
                }
            }
            ShieldedPool::Sapling => unreachable!(),
        };

        let mut ctx = CompactTx::default();
        let mut txid = vec![0u8; 32];
        rng.fill_bytes(&mut txid);
        ctx.txid = txid;
        match pool {
            ShieldedPool::Orchard => ctx.actions.push(action),
            ShieldedPool::Ironwood => ctx.ironwood_actions.push(action),
            ShieldedPool::Sapling => unreachable!(),
        }

        let mut hash = vec![0u8; 32];
        rng.fill_bytes(&mut hash);
        let cb = CompactBlock {
            hash,
            prev_hash: vec![0u8; 32],
            height: 1,
            vtx: vec![ctx],
            chain_metadata: Some(ChainMetadata {
                sapling_commitment_tree_size: 0,
                orchard_commitment_tree_size: u32::from(pool == ShieldedPool::Orchard),
                ironwood_commitment_tree_size: u32::from(pool == ShieldedPool::Ironwood),
            }),
            ..Default::default()
        };

        let decrypted = super::trial_decrypt_compact_block(&network, &cb, &scanning_keys).unwrap();
        let scanned = scan_block::<_, _, _, Infallible>(
            &network,
            cb,
            &scanning_keys,
            &SpendIdentifiers::empty(),
            Some(&BlockMetadata::from_parts(
                BlockHeight::from(0),
                BlockHash([0u8; 32]),
                Some(0),
                Some(0),
                Some(0),
            )),
            #[cfg(feature = "transparent-inputs")]
            |_addr| Ok(None),
        )
        .unwrap();

        let mut found = 0usize;
        for tx in scanned.transactions() {
            found += tx.sapling_outputs().len();
            found += tx.orchard_outputs().len();
            found += tx.ironwood_outputs().len();
        }
        assert_eq!(decrypted, 1, "{pool:?}");
        assert_eq!(found, decrypted, "{pool:?}");
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn trial_decrypt_matches_scan_for_owned_orchard_and_ironwood_notes() {
        assert_owned_note_matches_scan(ShieldedPool::Orchard);
        assert_owned_note_matches_scan(ShieldedPool::Ironwood);
    }

    /// A batch larger than one chunk per core must keep every decrypted note, in order.
    /// 128 copies of one real output forces the parallel split on any machine with at
    /// least two cores, and is still correct on one core.
    #[test]
    fn trial_decrypt_parallel_chunks_keep_every_note() {
        let network = Network::TestNetwork;
        let account = AccountId::ZERO;
        let usk = UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
        let ufvk = usk.to_unified_full_viewing_key();
        let sapling_dfvk = ufvk.sapling().expect("Sapling key is present").clone();
        let scanning_keys = ScanningKeys::from_account_ufvks([(account, ufvk)]);

        let mut cb = fake_compact_block(
            1u32.into(),
            BlockHash([0; 32]),
            Nullifier([0; 32]),
            &sapling_dfvk,
            Zatoshis::const_from_u64(5),
            false,
            None,
        );
        let real = cb.vtx[1].outputs[0].clone();
        const COPIES: usize = 128;
        cb.vtx[1].outputs = vec![real; COPIES];

        let decrypted = super::trial_decrypt_compact_block(&network, &cb, &scanning_keys).unwrap();
        assert_eq!(decrypted, COPIES);

        let scanned = scan_block::<_, _, _, Infallible>(
            &network,
            cb,
            &scanning_keys,
            &SpendIdentifiers::empty(),
            None,
            #[cfg(feature = "transparent-inputs")]
            |_addr| Ok(None),
        )
        .unwrap();
        let found: usize = scanned
            .transactions()
            .iter()
            .map(|tx| tx.sapling_outputs().len())
            .sum();
        assert_eq!(found, COPIES);
    }

    /// A note inside a 51-output transaction is missed only on mainnet, and only inside
    /// the sandblast window. Commitments are still recorded.
    #[test]
    fn spam_filter_misses_a_note_only_inside_the_mainnet_window() {
        use sapling::{
            note_encryption::{COMPACT_NOTE_SIZE, sapling_note_encryption},
            util::generate_random_rseed,
            value::NoteValue,
        };
        use zcash_note_encryption::Domain;
        use zcash_primitives::transaction::components::sapling::zip212_enforcement;
        use zcash_protocol::memo::MemoBytes;

        use crate::proto::compact_formats::{
            ChainMetadata, CompactBlock, CompactSaplingOutput, CompactTx,
        };
        use crate::scanning::{ScanOptions, SpamFilter, scan_block_with_options};
        use rand::rngs::SysRng;
        use rand_core::UnwrapErr;

        let account = AccountId::ZERO;

        fn owned_block(
            network: Network,
            height: BlockHeight,
            copies: usize,
            dfvk: &sapling::zip32::DiversifiableFullViewingKey,
        ) -> CompactBlock {
            use rand_core::Rng;
            let mut rng = UnwrapErr(SysRng);
            let zip212 = zip212_enforcement(&network, height);
            let to = dfvk.default_address().1;
            let rseed = generate_random_rseed(zip212, &mut rng);
            let note = sapling::Note::from_parts(to, NoteValue::from_raw(5), rseed);
            let encryptor = sapling_note_encryption(
                Some(dfvk.fvk().ovk),
                note.clone(),
                MemoBytes::empty().into_bytes(),
                &mut rng,
            );
            let output = CompactSaplingOutput {
                cmu: note.cmu().to_bytes().to_vec(),
                ephemeral_key: sapling::note_encryption::SaplingDomain::epk_bytes(encryptor.epk())
                    .0
                    .to_vec(),
                ciphertext: encryptor.encrypt_note_plaintext().0[..COMPACT_NOTE_SIZE].to_vec(),
            };
            let mut txid = vec![0u8; 32];
            rng.fill_bytes(&mut txid);
            let mut hash = vec![0u8; 32];
            rng.fill_bytes(&mut hash);
            let tx = CompactTx {
                txid,
                outputs: vec![output; copies],
                ..Default::default()
            };
            CompactBlock {
                hash,
                prev_hash: vec![0u8; 32],
                height: u64::from(u32::from(height)),
                vtx: vec![tx],
                chain_metadata: Some(ChainMetadata {
                    sapling_commitment_tree_size: copies as u32,
                    orchard_commitment_tree_size: 0,
                    ironwood_commitment_tree_size: 0,
                }),
                ..Default::default()
            }
        }

        let usk = UnifiedSpendingKey::from_seed(&Network::MainNetwork, &[0u8; 32], account)
            .expect("Valid USK");
        let ufvk = usk.to_unified_full_viewing_key();
        let dfvk = ufvk.sapling().expect("sapling").clone();
        let keys = ScanningKeys::from_account_ufvks([(account, ufvk)]);
        let filter = ScanOptions::default().spam_filter(SpamFilter::default());
        let inside = BlockHeight::from(1_820_000u32);
        let outside = BlockHeight::from(2_200_000u32);

        let missed = owned_block(Network::MainNetwork, inside, 51, &dfvk);
        let decrypted = super::trial_decrypt_compact_block_with_options(
            &Network::MainNetwork,
            &missed,
            &keys,
            &filter,
        )
        .unwrap();
        assert_eq!(decrypted, 0);
        let scanned = scan_block_with_options::<_, _, _, Infallible>(
            &Network::MainNetwork,
            missed,
            &keys,
            &SpendIdentifiers::empty(),
            None,
            filter,
            #[cfg(feature = "transparent-inputs")]
            |_addr| Ok::<_, Infallible>(None),
        )
        .unwrap();
        assert!(scanned.transactions().is_empty());
        assert_eq!(scanned.sapling().commitments().len(), 51);

        let kept = owned_block(Network::MainNetwork, outside, 51, &dfvk);
        let decrypted = super::trial_decrypt_compact_block_with_options(
            &Network::MainNetwork,
            &kept,
            &keys,
            &filter,
        )
        .unwrap();
        assert_eq!(decrypted, 51);
    }

    #[cfg(feature = "orchard")]
    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(24))]

        /// An Ironwood output (a version 3 note in `tx.ironwood_actions`) is detected by the
        /// scanner using the account's Orchard viewing key under the Ironwood note-encryption
        /// domain, and is reported as an Ironwood output distinct from the Orchard pool. This
        /// exercises the fix that decrypts Ironwood notes with `IronwoodDomain` rather than
        /// `OrchardDomain` (which, accepting only version 2 plaintexts, would silently fail to
        /// detect the note). Fuzzing the value, diversified address index, and key scope covers a
        /// range of notes the wallet must detect.
        #[test]
        fn scan_block_detects_ironwood_note(
            value in 1u64..=1_000_000_000u64,
            diversifier_index in 0u32..8,
            internal in proptest::bool::ANY,
        ) {
            let network = Network::TestNetwork;
            let account = AccountId::ZERO;
            let usk =
                UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
            let ufvk = usk.to_unified_full_viewing_key();
            let orchard_fvk = ufvk.orchard().expect("Orchard key is present").clone();
            let scanning_keys = ScanningKeys::from_account_ufvks([(account, ufvk)]);

            let scope = if internal { Scope::Internal } else { Scope::External };
            let mut rng = UnwrapErr(SysRng);
            let recipient = orchard_fvk.address_at(diversifier_index, scope);

            // Build a version 3 (Ironwood) compact action. `rho` is derived from the revealed
            // nullifier exactly as the crate does internally (`Rho::from_nf_old(nf) ==
            // Rho(nf.inner())`, which `Rho::from_bytes(&nf.to_bytes())` reconstructs), so the domain
            // the scanner builds via `IronwoodDomain::for_compact_action` will match and decryption
            // will succeed.
            let nf_old =
                orchard::note::Nullifier::from_bytes(&pallas::Base::random(&mut rng).to_repr())
                    .unwrap();
            let rho = Rho::from_bytes(&nf_old.to_bytes()).unwrap();
            let rseed = loop {
                let mut bytes = [0u8; 32];
                rng.fill_bytes(&mut bytes);
                if let Some(rseed) = Option::from(RandomSeed::from_bytes(bytes, &rho)) {
                    break rseed;
                }
            };
            let note = Note::from_parts(
                recipient,
                NoteValue::from_raw(value),
                rho,
                rseed,
                NoteVersion::V3,
            )
            .unwrap();
            let encryptor = IronwoodNoteEncryption::new(
                Some(orchard_fvk.to_ovk(Scope::External)),
                note,
                [0u8; 512],
            );
            let cmx = ExtractedNoteCommitment::from(note.commitment());
            let ephemeral_key = IronwoodDomain::epk_bytes(encryptor.epk());
            let enc_ciphertext = encryptor.encrypt_note_plaintext();

            let action = CompactOrchardAction {
                nullifier: nf_old.to_bytes().to_vec(),
                cmx: cmx.to_bytes().to_vec(),
                ephemeral_key: ephemeral_key.0.to_vec(),
                ciphertext: enc_ciphertext.0[..::orchard::note_encryption::COMPACT_NOTE_SIZE].to_vec(),
            };

            let mut ctx = CompactTx::default();
            let mut txid = vec![0u8; 32];
            rng.fill_bytes(&mut txid);
            ctx.txid = txid;
            ctx.ironwood_actions.push(action);

            let mut cb = CompactBlock {
                hash: {
                    let mut hash = vec![0u8; 32];
                    rng.fill_bytes(&mut hash);
                    hash
                },
                prev_hash: vec![0u8; 32],
                height: 1,
                ..Default::default()
            };
            cb.vtx.push(ctx);
            // The block contains a single Ironwood action and no Sapling or Orchard outputs, so
            // only the Ironwood tree grows (from 0 to 1).
            cb.chain_metadata = Some(ChainMetadata {
                sapling_commitment_tree_size: 0,
                orchard_commitment_tree_size: 0,
                ironwood_commitment_tree_size: 1,
            });

            let mut runners = BatchRunners::<_, (), (), ()>::for_keys(10, &scanning_keys);
            runners.add_block(&network, cb.clone()).unwrap();
            runners.flush();

            let scanned_block = scan_block_with_runners::<_, _, _, _, _, _, Infallible>(
                &network,
                cb,
                &scanning_keys,
                &SpendIdentifiers::empty(),
                Some(&BlockMetadata::from_parts(
                    BlockHeight::from(0),
                    BlockHash([0u8; 32]),
                    Some(0),
                    Some(0),
                    Some(0),
                )),
                Some(&mut runners),
                &ScanOptions::default(),
                #[cfg(feature = "transparent-inputs")]
                |_addr| Ok::<_, Infallible>(None),
            )
            .unwrap();

            let txs = scanned_block.transactions();
            prop_assert_eq!(txs.len(), 1);
            let tx = &txs[0];
            // The note appears as an Ironwood output, not an Orchard one.
            prop_assert_eq!(tx.orchard_outputs().len(), 0);
            prop_assert_eq!(tx.ironwood_outputs().len(), 1);
            prop_assert_eq!(tx.ironwood_outputs()[0].account_id(), &account);
            prop_assert_eq!(tx.ironwood_outputs()[0].note().0.value().inner(), value);
            prop_assert_eq!(
                tx.ironwood_outputs()[0].note_commitment_tree_position(),
                Position::from(0)
            );

            prop_assert_eq!(scanned_block.ironwood().final_tree_size(), 1);
            prop_assert_eq!(scanned_block.orchard().final_tree_size(), 0);
        }
    }

    #[cfg(feature = "orchard")]
    #[test]
    fn malformed_compact_ironwood_spend_nullifier_is_a_scan_error() {
        let network = Network::TestNetwork;
        let account = AccountId::ZERO;
        let usk = UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
        let scanning_keys =
            ScanningKeys::from_account_ufvks([(account, usk.to_unified_full_viewing_key())]);

        // A compact Ironwood action whose revealed nullifier is not 32 bytes, as a buggy or
        // malicious lightwalletd might serve. The output fields are well-formed, so it is the
        // spend-side nullifier validation that must reject the block (rather than panicking).
        let action = CompactOrchardAction {
            nullifier: vec![0u8; 31],
            cmx: vec![0u8; 32],
            ephemeral_key: vec![0u8; 32],
            ciphertext: vec![0u8; 52],
        };
        let mut ctx = CompactTx {
            txid: vec![0u8; 32],
            ..Default::default()
        };
        ctx.ironwood_actions.push(action);
        let mut cb = CompactBlock {
            hash: vec![0u8; 32],
            prev_hash: vec![0u8; 32],
            height: 1,
            ..Default::default()
        };
        cb.vtx.push(ctx);
        cb.chain_metadata = Some(ChainMetadata {
            sapling_commitment_tree_size: 0,
            orchard_commitment_tree_size: 0,
            ironwood_commitment_tree_size: 1,
        });

        // Single-threaded scan (no batch runners); the spend-side nullifier check runs first.
        let result = scan_block_with_runners::<_, _, _, (), (), (), Infallible>(
            &network,
            cb,
            &scanning_keys,
            &SpendIdentifiers::empty(),
            Some(&BlockMetadata::from_parts(
                BlockHeight::from(0),
                BlockHash([0u8; 32]),
                Some(0),
                Some(0),
                Some(0),
            )),
            None,
            &ScanOptions::default(),
            #[cfg(feature = "transparent-inputs")]
            |_addr| Ok::<_, Infallible>(None),
        );
        assert!(
            matches!(
                result,
                Err(ScanBlockError::Scan(ScanError::EncodingInvalid {
                    pool_type: ShieldedPool::Ironwood,
                    index: 0,
                    ..
                }))
            ),
            "a malformed Ironwood spend nullifier must produce a handleable ScanError",
        );
    }

    #[test]
    fn scan_block_with_txs_after_my_tx() {
        fn go(scan_multithreaded: bool) {
            let network = Network::TestNetwork;
            let account = AccountId::ZERO;
            let usk =
                UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
            let ufvk = usk.to_unified_full_viewing_key();
            let sapling_dfvk = ufvk.sapling().expect("Sapling key is present").clone();
            let scanning_keys = ScanningKeys::from_account_ufvks([(account, ufvk)]);

            let cb = fake_compact_block(
                1u32.into(),
                BlockHash([0; 32]),
                Nullifier([0; 32]),
                &sapling_dfvk,
                Zatoshis::const_from_u64(5),
                true,
                Some((0, 0)),
            );
            assert_eq!(cb.vtx.len(), 3);

            let mut batch_runners = if scan_multithreaded {
                let mut runners = BatchRunners::<_, (), (), ()>::for_keys(10, &scanning_keys);
                runners
                    .add_block(&Network::TestNetwork, cb.clone())
                    .unwrap();
                runners.flush();

                Some(runners)
            } else {
                None
            };

            let scanned_block = scan_block_with_runners::<_, _, _, _, _, _, Infallible>(
                &network,
                cb,
                &scanning_keys,
                &SpendIdentifiers::empty(),
                None,
                batch_runners.as_mut(),
                &ScanOptions::default(),
                #[cfg(feature = "transparent-inputs")]
                |_addr| Ok::<_, Infallible>(None),
            )
            .unwrap();
            let txs = scanned_block.transactions();
            assert_eq!(txs.len(), 1);

            let tx = &txs[0];
            assert_eq!(tx.block_index(), 1.into());
            assert_eq!(tx.sapling_spends().len(), 0);
            assert_eq!(tx.sapling_outputs().len(), 1);
            assert_eq!(tx.sapling_outputs()[0].index(), 0);
            assert_eq!(tx.sapling_outputs()[0].account_id(), &AccountId::ZERO);
            assert_eq!(tx.sapling_outputs()[0].note().value().inner(), 5);

            assert_eq!(
                scanned_block
                    .sapling()
                    .commitments()
                    .iter()
                    .map(|(_, retention)| *retention)
                    .collect::<Vec<_>>(),
                vec![
                    Retention::Ephemeral,
                    Retention::Marked,
                    Retention::Checkpoint {
                        id: scanned_block.height(),
                        marking: Marking::None
                    }
                ]
            );
        }

        go(false);
        go(true);
    }

    #[test]
    fn scan_block_with_my_spend() {
        let network = Network::TestNetwork;
        let account = AccountId::try_from(12).unwrap();
        let usk = UnifiedSpendingKey::from_seed(&network, &[0u8; 32], account).expect("Valid USK");
        let ufvk = usk.to_unified_full_viewing_key();
        let scanning_keys = ScanningKeys::<AccountId, Infallible>::empty();

        let nf = Nullifier([7; 32]);
        let spend_ids = SpendIdentifiers::new(
            Nullifiers::new(
                vec![(account, nf)],
                #[cfg(feature = "orchard")]
                vec![],
                #[cfg(feature = "orchard")]
                vec![],
            ),
            #[cfg(feature = "transparent-inputs")]
            HashMap::new(),
        );

        let cb = fake_compact_block(
            1u32.into(),
            BlockHash([0; 32]),
            nf,
            ufvk.sapling().unwrap(),
            Zatoshis::const_from_u64(5),
            false,
            Some((0, 0)),
        );
        assert_eq!(cb.vtx.len(), 2);

        let scanned_block = scan_block::<_, _, _, Infallible>(
            &network,
            cb,
            &scanning_keys,
            &spend_ids,
            None,
            #[cfg(feature = "transparent-inputs")]
            |_addr| Ok::<_, Infallible>(None),
        )
        .unwrap();
        let txs = scanned_block.transactions();
        assert_eq!(txs.len(), 1);

        let tx = &txs[0];
        assert_eq!(tx.block_index(), 1.into());
        assert_eq!(tx.sapling_spends().len(), 1);
        assert_eq!(tx.sapling_outputs().len(), 0);
        assert_eq!(tx.sapling_spends()[0].index(), 0);
        assert_eq!(tx.sapling_spends()[0].nf(), &nf);
        assert_eq!(tx.sapling_spends()[0].account_id(), &account);

        assert_eq!(
            scanned_block
                .sapling()
                .commitments()
                .iter()
                .map(|(_, retention)| *retention)
                .collect::<Vec<_>>(),
            vec![
                Retention::Ephemeral,
                Retention::Checkpoint {
                    id: scanned_block.height(),
                    marking: Marking::None
                }
            ]
        );
    }
}
