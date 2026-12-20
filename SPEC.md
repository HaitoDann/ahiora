# Spécification du protocole Ahiora

Unité: AHIO

## 1. Principe
Une monnaie qui permet de transférer et conserver de la valeur.
C'est une chaine permissionnée qui peut ajouter ou retirer des validateurs
On exclut toute les mécanique de protocole comme le minage, le stake, les smart contract etc
L'émission est centralisée vers une réserve centrale.
Les nœuds sont élagués par défaut. Un nœud archive garde tout l'historique.

## 2. Primitives cryptographique


| Élément | Choix | Bibliothèque |
|---|---|---|
| Hachage | SHA3-256, 32 octets | `sha3` |
| Signature | ed25519 (RFC 8032) | `ed25519-dalek` |
| Adresse | les 32 octets de `H("ahi/address", clé typée)` | sha3 |
| Affichage d'adresse | Bech32m, préfixe `ahi` (`ahi1…`), casse mixte refusée | `bech32` |
| Clé publique typée | 1 octet d'algorithme ‖ clé (`0x01` = ed25519) | — |

Tout hachage utilise SHA3-256(longueur de l'étiquette sur 8 octets ‖ étiquette ‖ données)
`ahi/…`. Tout message signé est une empreinte étiquetée.

Un nouvel algorithme (post-quantique) s'ajoute par une nouvelle version du protocole, sans
changer les adresses existantes.



## 3. Unité et montant

1 AHIO possède 10⁹ unités soit 9 décimales. Tout montant est un `u64` en unités.
Le plafond maximal est de 10⁹ AHIO soit 1 milliard de token maximum et un total de 10¹⁸ unités.
Toute arithmétique sur les montants est vérifiée : un dépassement est une erreur, jamais un bouclage.

## 4. Méthode d'emission Melt & Forge

Il faut voir Ahiora comme une forge avec une énorme cuve de métal. Pour forger une pièce il faut prendre du métal de la cuve et lorqu'il y a une transaction une fraction de pièce est refondu dans la cuve. Plus la cuve se vide moins la forge produit de pièce.
Réservoir + offre en circulation = 1 Md.

Objectif : S(t) = 10⁹ × (1 − 2^(−t/5)), t en années de blocs
(1 an = 2 628 000 blocs). Demi-vie : 5 ans.

À chaque bloc, après les transactions :

    forge = réservoir / D     (division entière, arrondie vers le bas)
    D     = 18 957 013

La forge est créditée à l'adresse de réserve. S(t) est le total forgé ;
les frais fondus retournent au réservoir et sont reforgés, donc l'offre
en circulation reste inférieure ou égale à S(t).

Invariant : réservoir + offre = 10⁹ AHIO, à chaque bloc.

La forge limite ce qui est créé, pas ce qui est dépensé : ce qui est
déjà dans la réserve peut être dépensé à tout moment.

L'émission vers d'autre compte pour que l'AHIO se mette à circuler pourra se faire par plusieurs méthode hors du protocole et distribuer via transation partant de la réserve:
- Ahiora Quest (même principe que les Nerva quest, des petites missions faciles à prouver récompensé en AHIO)
- Ahiora Funding (On pourrait concevoir une plateforme d'échange de service ou de ressource fonctionnant avec le AHIO et des gens qui proposent des projets interressant pourrait faire des demandes pour avoir un finacement en AHIO pour achter des services sur cette plateforme)
- Bug bounty (récompense en trouvant des bugs sur le protocole)
- Subvention pour les développeur qui aide à l'améliorations du protocole en codant ou trouvant de nouvelles idées
- Ahiora community (un mécanisme qui permettrait a la communauté Ahiora de voter pour des initiatives financé en ahiora)
Quelques idées comme ça, toujours en recherche

## 5. Comptes
Un compte possède une adresse, un solde et un nonce
Un compte a un solde nul ou au moins égal au solde minimum (0,01 AHIO).
Un compte n'est jamais supprimé : son nonce empêche le rejeu.

## 6. Transactions

Deux types de transaction : `Transfer` et `SetValidators`.

### 6.1 Transfert

Champs : `chain_id`, `from` (clé publique), `to` (adresse), `amount`, `fee`,
`nonce`, `signature`.

La signature porte sur `H("ahi/tx", encodage de tous les champs sauf la
signature)`.

Un transfert est valide si et seulement si :

1. `chain_id` est celui de la chaîne ;
2. la signature est valide pour `from` ;
3. `nonce` est égal au nonce du compte émetteur ;
4. `fee ≥ frais_minimum` (paramètre de genèse, proposé : 0,001 AHIO) ;
5. `amount > 0` ;
6. `solde(from) ≥ amount + fee` ;
7. après le transfert, chaque compte touché a un solde nul ou au moins
   égal au solde minimum (0,01 AHIO).

Effet : `solde(from) −= amount + fee`, `solde(to) += amount`,
`nonce(from) += 1`. Les frais sont fondus : l'offre baisse de `fee`,
le réservoir monte de `fee`.
Le transfert vers sois même est autorisé

### 6.2 Limites

- Au plus 2 000 transactions par bloc.

### 6.3 Actions d'administration

L'administration est un ensemble de 3 clés typées, fixé en genèse.
Une action est valide avec les signatures de 2 clés différentes sur 3.

Champs : `chain_id`, `action`, `nonce`, `signatures` (liste de couples
index de clé, signature).

Actions possibles :

- `SetValidators(liste)` : remplace l'ensemble des validateurs ;
- `ReplaceAdminKey(index, nouvelle clé)` : remplace une clé
  d'administration (perdue ou compromise) ;
- `SetParams(frais_minimum, max_tx_par_bloc)` : change les paramètres,
  chacun dans ses bornes :
  - `frais_minimum` entre 0,0001 et 0,1 AHIO ;
  - `max_tx_par_bloc` entre 100 et 10 000.

La signature porte sur `H("ahi/admin", chain_id ‖ action ‖ nonce)`.

Une action est valide si et seulement si :

1. `chain_id` est celui de la chaîne ;
2. elle porte au moins 2 signatures valides, de 2 clés
   d'administration différentes ;
3. `nonce` est égal au nonce d'administration (un compteur dans l'état,
   distinct des comptes) ;
4. pour `SetValidators` : au moins 4 validateurs, sans doublon, clés
   d'un algorithme connu ;
5. pour `ReplaceAdminKey` : la nouvelle clé n'est pas déjà une clé
   d'administration ;
6. pour `SetParams` : chaque valeur est dans ses bornes.

Effet : `nonce d'administration += 1`. L'action entre en vigueur
`délai_activation` blocs après le bloc qui la contient (paramètre de
genèse, 7 200 blocs ≈ 1 jour ; non modifiable). Une nouvelle action du
même type remplace celle du même type en attente.

Ne peuvent jamais être administrés : le plafond, la forge, les soldes,
l'adresse de réserve, le solde minimum, le délai d'activation.

## 7. Blocs

Un bloc vise 12 secondes. En-tête : `chain_id`, `height`, `prev_hash`,
`timestamp_ms` (indicatif, hors économie), `proposer`, `tx_root`,
`state_root`.
- `tx_root` : racine de Merkle des empreintes `H("ahi/tx", …)` des
  transactions, dans l'ordre du bloc.
- `state_root` : empreinte de l'état **après** le bloc.

Application : les transactions dans l'ordre, puis la forge. Une seule
transaction invalide rend le bloc entier invalide.


## 8. Consensus

BFT de type Tendermint (algorithme publié). 
Proposeur du tour r à la hauteur h : validateur (h + r) mod n, dans l'ordre de la liste.
Avec n validateurs à poids égal, le quorum est strictement plus des 2/3 de n ; on tolère
f = (n − 1) / 3 pannes (arrondi vers le bas). Minimum : 4 validateurs.
Un validateur ne signe jamais deux votes différents pour la même hauteur,
le même tour et le même type.

## 9. Genèse

Fichier JSON : `chain_id`, clés des validateurs initiaux (au moins 4),
clé d'administration, adresse de réserve, `frais_minimum`, solde minimum,les 3 clés d'administration, délai_activation et les paramètres initiaux
Aucun solde initial : l'offre vaut 0.

## Encodage

Encodage binaire canonique borsh : un même objet donne toujours les mêmes octets.
