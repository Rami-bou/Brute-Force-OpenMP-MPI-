#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "md5.h"
#include "md5.c"
#include <mpi.h>
#include <omp.h>

#define MAX_PASSWORDS 10
#define MAX_LINE 100
#define MAX_SYSTEMS 5
#define MAX_HASHES 10
#define M 50000000LL

struct ResultatCassage {
    int system_number;
    long long found_i;
    char found_with_pw[MAX_LINE];
    int ligne_hash;
    int found; 
};

struct ResultatCassage results[1];

void hash_to_string(unsigned char hash[16], char *str) {
    for (int i = 0; i < 16; i++) {
        sprintf(str + i * 2, "%02x", hash[i]);
    }
    str[32] = '\0';
}

void compute_chained_hash(const char *password, long long iterations, char *result_str) {
    unsigned char current[16];
    calcul_md5((unsigned char*)password, strlen(password), current);
    for (long long k = 1; k < iterations; k++) {
        calcul_md5(current, 16, current);
    }
    hash_to_string(current, result_str);
}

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


void sendToWorker(int rank) {

    int nb_common, nb_hashes;

    char all_pw[MAX_PASSWORDS][MAX_LINE];
    char passwd_courant[MAX_PASSWORDS][MAX_LINE];

    nb_common = lire_fichier(
        "/home/rami/Documents/projects/parallel/liste_mot_de_passes/liste_mots_de_passe/high_frequency_passwords_list.txt",
        all_pw,
        MAX_PASSWORDS
    );

    for (int i = 0; i < 3; i++) {
        strcpy(passwd_courant[i], all_pw[i]);
    }

    char filename[256];
    char hashes[MAX_HASHES][MAX_LINE];
    sprintf(filename,
        "/home/rami/Documents/projects/parallel/liste_mot_de_passes/liste_mots_de_passe/systeme_%d.phl",
        rank);

    nb_hashes = lire_fichier(filename, hashes, MAX_HASHES);
    printf("Sending Data To Worker\n");
    fflush(stdout);
    // Envoier les données aux workers
    // Envoie les 3 premiers mots de passe
    MPI_Send(passwd_courant, 3 * MAX_LINE, MPI_CHAR, rank, 0, MPI_COMM_WORLD);
    // Envoie les hashes
    MPI_Send(hashes, nb_hashes * MAX_LINE, MPI_CHAR, rank, 1, MPI_COMM_WORLD);
}

void masterCode(int size) {
    
    struct ResultatCassage recv_result;
    for (int rank = 1; rank < size && rank <= MAX_SYSTEMS; rank++) {
        sendToWorker(rank);
    }
    // l'affichafe des résultats pour chaque worker par le master
    for (int rank = 1; rank < size; rank++) {
        MPI_Recv(&recv_result,
                sizeof(struct ResultatCassage),
                MPI_BYTE,
                MPI_ANY_SOURCE,
                2,
                MPI_COMM_WORLD,
                MPI_STATUS_IGNORE);

        if (recv_result.found) {
            printf("\n===== RÉSULTAT FINAL =====\n");
            printf("Système : %d\n", recv_result.system_number);
            printf("Mot de passe : %s\n", recv_result.found_with_pw);
            printf("i = %lld\n", recv_result.found_i);
            printf("Ligne hash : %d\n", recv_result.ligne_hash);
            printf("==========================\n");
            fflush(stdout);
        }
    }
}

void workerCode(int rank) {
    char passwd_courant[3][MAX_LINE];
    char hashes[MAX_HASHES][MAX_LINE];

    printf("Receiving Data From Master\n");
    fflush(stdout);
    // la reception des données depuis le master
    MPI_Recv(passwd_courant, 3 * MAX_LINE, MPI_CHAR, 0, 0, MPI_COMM_WORLD, MPI_STATUS_IGNORE);
    MPI_Recv(hashes, MAX_HASHES * MAX_LINE, MPI_CHAR, 0, 1, MPI_COMM_WORLD, MPI_STATUS_IGNORE);

    results[0].found = 0;
    int count = 0;
    #pragma omp parallel for collapse(2)
    for (int k = 1; k <= 9; k++) {
        for (int p = 0; p < 3; p++) {
            if (count == 5) break;
            char computed[33];
            long long i_val = k * M;
            compute_chained_hash(passwd_courant[p], i_val, computed);

            for (int h = 0; h < MAX_HASHES; h++) {
                if (strcmp(computed, hashes[h]) == 0) {
                    #pragma omp critical
                    {
                        if (results[0].found == 0) {
                            results[0].found = 1;
                            results[0].system_number = rank;
                            results[0].found_i = i_val;
                            results[0].ligne_hash = h;
                            strcpy(results[0].found_with_pw, passwd_courant[p]);
                            // l'envoi du résultat au master pour chaque worker
                            MPI_Send(&results[0], sizeof(struct ResultatCassage), MPI_BYTE, 0, 2, MPI_COMM_WORLD);
                            printf("SUCCÈS ! Système %d → i = %lld (k=%d) avec '%s'\n", rank, i_val, k, passwd_courant[p]);
                            fflush(stdout);
                        }
                    }
                }
            }
        }
    }
}

void main() {
    
    int rank, size;
    MPI_Init(NULL, NULL);
    MPI_Comm_rank(MPI_COMM_WORLD, &rank);
    MPI_Comm_size(MPI_COMM_WORLD, &size);
    double start_time = MPI_Wtime();
    if (rank == 0) {
        masterCode(size);
    } else {
        workerCode(rank);
    }
    double end_time = MPI_Wtime();
    MPI_Finalize();
    printf("Time is %f seconds.\n", end_time - start_time);
}
