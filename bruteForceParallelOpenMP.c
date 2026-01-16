#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <omp.h>
#include "md5.h"
#include "md5.c"

#define M 50000000LL
#define MAX_LINE 100
#define MAX_PASSWORDS 200
#define MAX_HASHES_PER_SYSTEM 10
#define MAX_SYSTEMS 5


struct ResultatCassage {
    int system_number;
    long long found_i;
    char found_with_pw[MAX_LINE];
    int ligne_hash;
    int found;  // 1 = i trouvé
};

// Variables globales partagées entre threads
char passwd_courant[MAX_PASSWORDS][MAX_LINE];
char system_hashes[MAX_SYSTEMS + 1][MAX_HASHES_PER_SYSTEM][MAX_LINE];
int nb_common;
int nb_hashes_per_system[MAX_SYSTEMS + 1];
struct ResultatCassage results[MAX_SYSTEMS + 1];

// Variable partagée -->système actuellement traité
int current_system = 1;  
int all_done = 0;        // quand tous les systèmes sont traités

void hash_to_string(unsigned char hash[16], char *str) {
    for (int i = 0; i < 16; i++) {
        sprintf(str + i * 2, "%02x", hash[i]);
    }
    str[32] = '\0';
}

// fonction pour calculer le hash du password
void compute_chained_hash(const char *password, long long iterations, char *result_str) {
    unsigned char current[16];
    calcul_md5((unsigned char*)password, strlen(password), current);
    #pragma omp parallel for schedule(dynamic)
    for (long long k = 1; k < iterations; k++) {
        calcul_md5(current, 16, current);
    }
    hash_to_string(current, result_str);
}

// fonction qui lit les fichiers
int lire_fichier(const char *filename, char lines[][MAX_LINE], int max_lines) {
    FILE *f = fopen(filename, "r");
    if (!f) {
        printf("Erreur ouverture : %s\n", filename);
        return 0;
    }
    int count = 0;
    char buffer[MAX_LINE];
    while (count < max_lines && fgets(buffer, MAX_LINE, f)) {
        buffer[strcspn(buffer, "\n")] = '\0';
        strcpy(lines[count], buffer);
        count++;
    }
    fclose(f);
    return count;
}

// fonction executee par chaque thread
void worker_thread() {
    int tid = omp_get_thread_num();

    while (1) {
    	// si on a teste tous les systems
        if (current_system > MAX_SYSTEMS) break;

        printf("[Thread %d] Travaille sur le système %d\n", tid, current_system);

        int local_found = 0;

        // Chaque thread teste toutes les combinaisons k et p (3 mots)
        #pragma omp for collapse(2)
        for (int k = 1; k <= 9 ; k++) {
            for (int p = 0; p < 3; p++) {
                char computed[33];
                long long i_val = k * M;
                compute_chained_hash(passwd_courant[p], i_val, computed);
                for (int h = 0; h < nb_hashes_per_system[current_system]; h++) {
                    if (strcmp(computed, system_hashes[current_system][h]) == 0) {
                        // i trouve
                        #pragma omp critical
                        {
                            if (results[current_system].found == 0) { 
                                results[current_system].found = 1;
                                results[current_system].system_number = current_system;
                                results[current_system].found_i = i_val;
                                results[current_system].ligne_hash = h;
                                strcpy(results[current_system].found_with_pw, passwd_courant[p]);

                                printf("[Thread %d] SUCCÈS ! Système %d → i = %lld (k=%d) avec '%s'\n", tid, current_system, i_val, k, passwd_courant[p]);
                                current_system++;
                            }
                        }
                        #pragma omp atomic write
                        local_found = 1;
                        break;
                    }
                }
            }
        }

        if (!local_found) {
            // Ce thread n'a rien trouvé → il attend un peu et réessaie le même système
            // (un autre thread a peut-être trouvé entre temps)
            #pragma omp taskyield
        }
    }
}

int main() {
    double start_time = omp_get_wtime();

    nb_common = lire_fichier("/home/rami/Documents/projects/parallel/liste_mot_de_passes/liste_mots_de_passe/high_frequency_passwords_list.txt",
                             passwd_courant, MAX_PASSWORDS);
    if (nb_common < 10) {
        printf("Erreur : pas assez de mots de passe courants !\n");
        return 1;
    }
    printf("Lu %d mots de passe courants.\n\n", nb_common);

    for (int i = 1; i <= MAX_SYSTEMS; i++) {
        char filename[256];
        sprintf(filename, "/home/rami/Documents/projects/parallel/liste_mot_de_passes/liste_mots_de_passe/systeme_%d.phl", i);
        nb_hashes_per_system[i] = lire_fichier(filename, system_hashes[i], MAX_HASHES_PER_SYSTEM);
    }

    for (int i = 1; i <= MAX_SYSTEMS; i++) {
        results[i].found = 0;
        results[i].found_i = -1;
    }

    printf("Démarrage du cassage collaboratif avec %d threads...\n\n", omp_get_max_threads());

    // parallelisation
    #pragma omp parallel shared(current_system, all_done, results)
    {
        worker_thread();
    }

    printf("\n=== RÉSUMÉ FINAL ===\n");
    for (int i = 1; i <= MAX_SYSTEMS; i++) {
        if (results[i].found) {
            printf("Système %d → i = %lld (k=%lld) trouvé avec mot de passe '%s'\n",
                   i, results[i].found_i, results[i].found_i / M, results[i].found_with_pw);
        } else {
            printf("Système %d → aucun i trouvé (sécurisé ?)\n", i);
        }
    }

    double end_time = omp_get_wtime();
    // le temps d'execution
    printf("\nTemps total : %.2f secondes\n", end_time - start_time);

    return 0;
}
